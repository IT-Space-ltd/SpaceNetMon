use crate::firewall_client;
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use snm_app::{
    ControlState, background_worker_priority,
    firewall_editor::{
        FirewallRuleEditorControlState, current_firewall_rule_editor_platform,
        firewall_rule_editor_control_state,
    },
    firewall_state_change_signal, spawn_named,
};
use snm_app_ui::{
    AppWindow, FirewallBlockedRow, FirewallDeviceRuleRow, FirewallExternalFirewallRow,
    FirewallForwardedDeviceRow, FirewallForwardingZoneCounterRow, FirewallForwardingZoneRow,
    FirewallListenRow, FirewallRuleEditorAvailability, FirewallRuleGroupRow, FirewallRuleRow,
    FirewallServiceRow,
};
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct FirewallListenSocket {
    pub key: String,
    pub endpoint: String,
    pub process: String,
    pub detail: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
}

pub enum FirewallUiMessage {
    AskModeEnabled,
    Status(Result<Box<snm_core::FirewallDaemonStatus>, String>),
    TlsStatus(Result<Box<snm_core::TlsInspectionStatus>, String>),
    ThreatSyncError(String),
    DnsBypassSyncError(String),
    ListenSockets(Vec<FirewallListenSocket>),
    Prompts(Vec<snm_core::FirewallPrompt>),
    Notice(String),
    CustomServiceAdded,
    RuleSaved,
    ForwardingZoneSaved,
    DeviceRuleSaved,
    LanDnsSaved,
}

static LAST_FIREWALL_STATUS: Mutex<Option<snm_core::FirewallDaemonStatus>> = Mutex::new(None);
static LAST_THREAT_INDICATOR_SOURCES: std::sync::LazyLock<
    Mutex<Option<Arc<ThreatIndicatorSourceMap>>>,
> = std::sync::LazyLock::new(|| Mutex::new(None));
static ASK_MODE_OFFER_CACHE: Mutex<Option<Vec<AskModeOffer>>> = Mutex::new(None);
static ASK_MODE_OFFER_SELECTED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
static LAST_TLS_STATUS: Mutex<Option<snm_core::TlsInspectionStatus>> = Mutex::new(None);

/// Snapshot of the most recent daemon TLS inspection status, if the daemon
/// answered at least once. Used for per-connection TLS labeling and the
/// tray TLS-active indication.
pub fn last_tls_status() -> Option<snm_core::TlsInspectionStatus> {
    LAST_TLS_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
}

/// True while TLS inspection is enabled and its proxy is actually running.
pub fn tls_inspection_active() -> bool {
    last_tls_status().is_some_and(|status| status.enabled && status.proxy_running)
}

/// Drop the cached TLS status when the daemon cannot be reached so callers
/// report "unavailable" instead of a stale last-known state.
pub fn clear_tls_status() {
    if let Ok(mut cached) = LAST_TLS_STATUS.lock() {
        *cached = None;
    }
}
static LAST_TLS_APPLIED_CONFIG: Mutex<Option<snm_core::TlsInspectionConfig>> = Mutex::new(None);
static PENDING_GROUP_IMPORT: Mutex<Option<FirewallGroupImport>> = Mutex::new(None);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FirewallGroupImport {
    format: String,
    version: u32,
    group: snm_core::FirewallRuleGroup,
    rules: Vec<snm_core::FirewallRule>,
}

impl FirewallGroupImport {
    fn new(group: snm_core::FirewallRuleGroup, rules: Vec<snm_core::FirewallRule>) -> Self {
        Self {
            format: "spacenetmon-firewall-group".into(),
            version: 1,
            group,
            rules,
        }
    }
}

fn parse_firewall_group_import(text: &str) -> Result<FirewallGroupImport, String> {
    let import = serde_json::from_str::<FirewallGroupImport>(text).map_err(|e| e.to_string())?;
    if import.format != "spacenetmon-firewall-group" || import.version != 1 {
        return Err("unsupported firewall group export format or version".into());
    }
    if import.rules.is_empty() || import.rules.len() > 1000 {
        return Err("empty or too-large firewall group export".into());
    }
    if import.group.name.trim().len() > 96 {
        return Err("firewall rule group names must be at most 96 characters".into());
    }
    Ok(import)
}

const FIREWALL_STATUS_VISIBLE_WAIT: Duration = Duration::from_secs(2);
const FIREWALL_STATUS_HIDDEN_WAIT: Duration = Duration::from_secs(10);
const SYNC_VISIBLE_FALLBACK_WAIT: Duration = Duration::from_secs(30);
const SYNC_HIDDEN_FALLBACK_WAIT: Duration = Duration::from_secs(120);
const SYNC_RETRY_WAIT: Duration = Duration::from_secs(15);

fn firewall_status_wait(hidden: bool, prompt_sensitive: bool) -> Duration {
    // Ask mode holds packets only until the configured prompt timeout (which
    // can be as low as five seconds). There is no daemon prompt-change signal,
    // so that mode cannot honestly use the ten-second hidden cadence without
    // potentially hiding a prompt until after it expired.
    if hidden && !prompt_sensitive {
        FIREWALL_STATUS_HIDDEN_WAIT
    } else {
        FIREWALL_STATUS_VISIBLE_WAIT
    }
}

/// Persistent policy writes made inside this application notify the shared
/// firewall-state condvar. SQLite is not cross-process change notification,
/// however, so quiescent workers retain a deliberately slow integrity fallback
/// for unsupported external/database-writer changes. A pending failed daemon
/// synchronization always uses the shorter explicit retry deadline instead.
fn sync_wait_interval(hidden: bool, retry_in: Option<Duration>) -> Duration {
    if let Some(retry_in) = retry_in {
        return retry_in;
    }
    if hidden {
        SYNC_HIDDEN_FALLBACK_WAIT
    } else {
        SYNC_VISIBLE_FALLBACK_WAIT
    }
}

fn wait_for_firewall_state_change(revision: u64, timeout: Duration) {
    let _ = firewall_state_change_signal().wait_for_change(revision, Some(timeout));
}

fn should_forward_daemon_result<T>(
    result: &Result<T, String>,
    last_error: &mut Option<String>,
) -> bool {
    match result {
        Ok(_) => {
            *last_error = None;
            true
        }
        Err(error) => {
            if last_error.as_deref() == Some(error.as_str()) {
                false
            } else {
                *last_error = Some(error.clone());
                true
            }
        }
    }
}

fn should_forward_prompts(prompts_empty: bool, last_was_empty: &mut bool) -> bool {
    let forward = !prompts_empty || !*last_was_empty;
    *last_was_empty = prompts_empty;
    forward
}

pub fn start_status_worker(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    control: Arc<ControlState>,
    db: Arc<snm_app::db::Db>,
) {
    spawn_named("snm-fw-status", move || {
        background_worker_priority();
        let mut socket_tick = 4_u32;
        let mut prompt_sensitive = false;
        let mut last_status_error = None::<String>;
        let mut last_tls_error = None::<String>;
        let mut last_prompts_were_empty = false;
        loop {
            let state_revision = firewall_state_change_signal().revision();
            let profiling = snm_app::profile::phase_enabled();
            let total_started = snm_app::profile::start(profiling);
            let status_started = snm_app::profile::start(profiling);
            let status = firewall_client::status();
            let status_us = snm_app::profile::micros_since(status_started);
            let _ = snm_app::assistant::status_history::record_firewall_status_observation(
                &db,
                status.as_deref().ok(),
                snm_app::assistant::status_history::now_unix_ms(),
            );
            if let Ok(status) = &status {
                prompt_sensitive = status.enabled && status.mode == "ask";
            }
            let send_status = should_forward_daemon_result(&status, &mut last_status_error);
            if send_status {
                let _ = tx.send(FirewallUiMessage::Status(status));
            }
            let tls_status_started = snm_app::profile::start(profiling);
            let tls_status = firewall_client::tls_status();
            let tls_status_us = snm_app::profile::micros_since(tls_status_started);
            let send_tls_status = should_forward_daemon_result(&tls_status, &mut last_tls_error);
            if send_tls_status {
                let _ = tx.send(FirewallUiMessage::TlsStatus(tls_status));
            }
            let prompts_started = snm_app::profile::start(profiling);
            let prompts = firewall_client::prompts().unwrap_or_default();
            let prompts_us = snm_app::profile::micros_since(prompts_started);
            let send_prompts =
                should_forward_prompts(prompts.is_empty(), &mut last_prompts_were_empty);
            if send_prompts {
                let _ = tx.send(FirewallUiMessage::Prompts(prompts));
            }
            socket_tick += 1;
            let mut listen_scan_us = 0;
            let mut listen_scanned = false;
            if socket_tick >= 5 {
                socket_tick = 0;
                let listen_scan_started = snm_app::profile::start(profiling);
                let listen_sockets = scan_listen_sockets();
                listen_scan_us = snm_app::profile::micros_since(listen_scan_started);
                listen_scanned = true;
                let _ = tx.send(FirewallUiMessage::ListenSockets(listen_sockets));
            }
            if profiling {
                eprintln!(
                    "profile ts_unix_ms={} subject=fw-status total_us={} status_us={} tls_status_us={} prompts_us={} listen_scan_us={} listen_scanned={}",
                    snm_app::profile::unix_millis(),
                    snm_app::profile::micros_since(total_started),
                    status_us,
                    tls_status_us,
                    prompts_us,
                    listen_scan_us,
                    listen_scanned,
                );
            }
            let hidden = control.hidden.load(std::sync::atomic::Ordering::Relaxed);
            wait_for_firewall_state_change(
                state_revision,
                firewall_status_wait(hidden, prompt_sensitive),
            );
        }
    });
}

fn add_threat_firewall_entry(
    entry: &crate::models::BlacklistEntry,
    ips: &mut std::collections::BTreeSet<String>,
    cidrs: &mut std::collections::BTreeSet<String>,
    ipports: &mut std::collections::BTreeSet<String>,
    domains: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    match entry.kind.as_str() {
        "domain" => {
            domains.insert(snm_core::normalize_threat_domain(&entry.value)?);
        }
        "ip" => {
            let ip = entry
                .value
                .trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| format!("invalid enabled threat IP indicator {:?}", entry.value))?;
            ips.insert(ip.to_string());
        }
        "cidr" => {
            cidrs.insert(snm_core::normalize_threat_cidr(&entry.value)?);
        }
        "ipport" => {
            let (ip, port) = snm_core::parse_threat_ipport(&entry.value)?;
            ipports.insert(if ip.is_ipv6() {
                format!("[{ip}]:{port}")
            } else {
                format!("{ip}:{port}")
            });
        }
        _ => {}
    }
    Ok(())
}

/// Parse the user's routed/forwarded threat-exception setting into canonical
/// `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]` entries.
fn threat_forward_exceptions_from_setting(text: &str) -> Result<Vec<String>, String> {
    let mut exceptions = Vec::new();
    for value in text
        .split([',', '\n', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let canonical = snm_core::parse_threat_forward_exception(value)?.canonical();
        if !exceptions.contains(&canonical) {
            exceptions.push(canonical);
        }
    }
    exceptions.sort();
    Ok(exceptions)
}

fn threat_firewall_config_from_db(
    db: &crate::db::Db,
    enabled: bool,
) -> Result<snm_core::ThreatFirewallConfig, String> {
    let (revision, domain_indicators, rows, domain_rows) = db.enabled_threat_firewall_snapshot();
    let forward_exceptions =
        threat_forward_exceptions_from_setting(&db.get_setting("threat_forward_exceptions", ""))?;
    if !enabled {
        return Ok(snm_core::ThreatFirewallConfig {
            enabled: false,
            revision,
            forward_exceptions,
            ..Default::default()
        });
    }
    if rows.len() > snm_core::MAX_THREAT_FIREWALL_INDICATORS {
        return Err(format!(
            "at most {} raw enabled numeric threat indicators are supported",
            snm_core::MAX_THREAT_FIREWALL_INDICATORS
        ));
    }
    let mut ips = std::collections::BTreeSet::new();
    let mut cidrs = std::collections::BTreeSet::new();
    let mut ipports = std::collections::BTreeSet::new();
    let mut domains = std::collections::BTreeSet::new();
    if domain_rows.len() > snm_core::MAX_THREAT_FIREWALL_DOMAINS {
        return Err(format!(
            "at most {} raw enabled threat domain indicators are supported",
            snm_core::MAX_THREAT_FIREWALL_DOMAINS
        ));
    }
    // Feed snapshots are best-effort security data. Rows accepted by the
    // importer but rejected by the stricter enforcement canonicalizer (for
    // example overlong or empty DNS labels) must not prevent the remaining
    // hundreds of thousands of valid indicators from synchronizing.
    for value in domain_rows {
        if let Ok(domain) = snm_core::normalize_threat_domain(&value) {
            domains.insert(domain);
        }
    }
    for (kind, value) in rows {
        let entry = crate::models::BlacklistEntry {
            id: 0,
            kind,
            value,
            source: String::new(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        };
        add_threat_firewall_entry(&entry, &mut ips, &mut cidrs, &mut ipports, &mut domains)?;
    }
    let config = snm_core::ThreatFirewallConfig {
        enabled: true,
        revision,
        ips: ips.into_iter().collect(),
        cidrs: cidrs.into_iter().collect(),
        ipports: ipports.into_iter().collect(),
        domains: domains.into_iter().collect(),
        domain_indicators,
        forward_exceptions,
    };
    config.validate()?;
    Ok(config)
}

/// Synchronize the app's enabled threat indicators into the daemon.
/// The daemon stores the last accepted snapshot, so enforcement survives app
/// restarts. Updates are full replacement snapshots keyed by the blacklist
/// revision; there is no implicit per-frame or per-connection synchronization.
pub fn start_threat_sync_worker(
    db: Arc<crate::db::Db>,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    control: Arc<ControlState>,
) {
    spawn_named("snm-threat-sync", move || {
        background_worker_priority();
        let retry_interval = SYNC_RETRY_WAIT;
        let mut synced_key = None::<(bool, u64, String)>;
        let mut last_attempt = None::<std::time::Instant>;
        let mut last_error = String::new();
        loop {
            let state_revision = firewall_state_change_signal().revision();
            let profiling = snm_app::profile::phase_enabled();
            let total_started = snm_app::profile::start(profiling);
            let db_poll_started = snm_app::profile::start(profiling);
            let enabled = db.get_setting("threat_firewall_enabled", "0") == "1";
            let key = (
                enabled,
                db.blacklist_revision(),
                db.get_setting("threat_forward_exceptions", ""),
            );
            // A disabled default install has never had a threat policy to
            // clear, so do not noisily probe an unavailable firewall daemon.
            // Once an enabled snapshot has been accepted, however, remember
            // that fact; if turning enforcement off fails or the app exits,
            // the next start keeps retrying the explicit disable instead of
            // leaving stale daemon-enforced indicators behind.
            let last_synced = db.get_setting("threat_firewall_last_sync", "");
            let db_poll_us = snm_app::profile::micros_since(db_poll_started);
            let needs_sync =
                synced_key.as_ref() != Some(&key) && (enabled || last_synced.starts_with("1:"));
            let retry_due = last_attempt
                .map(|attempt| attempt.elapsed() >= retry_interval)
                .unwrap_or(true);
            let mut sync_us = 0;
            let mut sync_attempted = false;
            if needs_sync && retry_due {
                last_attempt = Some(std::time::Instant::now());
                sync_attempted = true;
                let sync_started = snm_app::profile::start(profiling);
                let result = threat_firewall_config_from_db(&db, enabled)
                    .and_then(firewall_client::set_threat_intel);
                sync_us = snm_app::profile::micros_since(sync_started);
                match result {
                    Ok(status) => {
                        db.set_setting(
                            "threat_firewall_last_sync",
                            &format!("{}:{}", if enabled { 1 } else { 0 }, key.1),
                        );
                        synced_key = Some(key.clone());
                        if !last_error.is_empty() {
                            last_error.clear();
                            let _ = tx.send(FirewallUiMessage::ThreatSyncError(String::new()));
                        }
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(error) => {
                        if error != last_error {
                            last_error = error.clone();
                            let _ = tx.send(FirewallUiMessage::ThreatSyncError(error));
                        }
                    }
                }
            } else if !needs_sync && synced_key.as_ref() != Some(&key) {
                // Disabled with no previously accepted enabled policy is the
                // quiescent state; no daemon round-trip is needed.
                synced_key = Some(key.clone());
            }
            if profiling {
                eprintln!(
                    "profile ts_unix_ms={} subject=threat-sync total_us={} db_poll_us={} sync_us={} sync_attempted={} needs_sync={} retry_due={}",
                    snm_app::profile::unix_millis(),
                    snm_app::profile::micros_since(total_started),
                    db_poll_us,
                    sync_us,
                    sync_attempted,
                    needs_sync,
                    retry_due,
                );
            }
            let pending_sync =
                synced_key.as_ref() != Some(&key) && (enabled || last_synced.starts_with("1:"));
            let retry_in = if pending_sync {
                let elapsed = last_attempt.map(|attempt| attempt.elapsed());
                Some(match elapsed {
                    Some(elapsed) if elapsed < retry_interval => retry_interval - elapsed,
                    _ => Duration::ZERO,
                })
            } else {
                None
            };
            let hidden = control.hidden.load(std::sync::atomic::Ordering::Relaxed);
            wait_for_firewall_state_change(state_revision, sync_wait_interval(hidden, retry_in));
        }
    });
}

/// Parse the user's DNS-bypass destination-exception setting into canonical
/// IP/CIDR entries. These accept chosen destinations on remote ports 53/853
/// while the bypass rejects are installed.
fn dns_bypass_exceptions_from_setting(text: &str) -> Result<Vec<String>, String> {
    let mut exceptions = Vec::new();
    for value in text
        .split([',', '\n', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let canonical = snm_core::normalize_threat_cidr(value)?;
        if !exceptions.contains(&canonical) {
            exceptions.push(canonical);
        }
    }
    exceptions.sort();
    Ok(exceptions)
}

fn dns_bypass_config_from_db(db: &crate::db::Db) -> Result<snm_core::DnsBypassConfig, String> {
    let config = snm_core::DnsBypassConfig {
        enabled: db.get_setting("dns_bypass_enabled", "0") == "1",
        block_public_doh: db.get_setting("dns_bypass_block_doh", "1") != "0",
        exceptions: dns_bypass_exceptions_from_setting(
            &db.get_setting("dns_bypass_exceptions", ""),
        )?,
    };
    config.validate()?;
    Ok(config)
}

/// Synchronize the app's DNS-bypass opt-in into the daemon. The daemon stores
/// the last accepted config, so the setting survives app restarts and is only
/// enforced while the firewall is enabled and the daemon resolver provably
/// owns system DNS. Same full-snapshot/last-sync discipline as the threat
/// worker: a previously accepted enabled policy is explicitly disabled on the
/// next successful sync rather than left stale.
pub fn start_dns_bypass_sync_worker(
    db: Arc<crate::db::Db>,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    control: Arc<ControlState>,
) {
    spawn_named("snm-dns-bypass", move || {
        background_worker_priority();
        let retry_interval = SYNC_RETRY_WAIT;
        let mut synced_key = None::<(bool, bool, String)>;
        let mut last_attempt = None::<std::time::Instant>;
        let mut last_error = String::new();
        loop {
            let state_revision = firewall_state_change_signal().revision();
            let profiling = snm_app::profile::phase_enabled();
            let total_started = snm_app::profile::start(profiling);
            let db_poll_started = snm_app::profile::start(profiling);
            let enabled = db.get_setting("dns_bypass_enabled", "0") == "1";
            let key = (
                enabled,
                db.get_setting("dns_bypass_block_doh", "1") != "0",
                db.get_setting("dns_bypass_exceptions", ""),
            );
            let last_synced = db.get_setting("dns_bypass_last_sync", "");
            let db_poll_us = snm_app::profile::micros_since(db_poll_started);
            let needs_sync =
                synced_key.as_ref() != Some(&key) && (enabled || last_synced.starts_with("1:"));
            let retry_due = last_attempt
                .map(|attempt| attempt.elapsed() >= retry_interval)
                .unwrap_or(true);
            let mut sync_us = 0;
            let mut sync_attempted = false;
            if needs_sync && retry_due {
                last_attempt = Some(std::time::Instant::now());
                sync_attempted = true;
                let sync_started = snm_app::profile::start(profiling);
                let result =
                    dns_bypass_config_from_db(&db).and_then(firewall_client::set_dns_bypass);
                sync_us = snm_app::profile::micros_since(sync_started);
                match result {
                    Ok(status) => {
                        db.set_setting(
                            "dns_bypass_last_sync",
                            &format!("{}:{}", if enabled { 1 } else { 0 }, key.1 as u8),
                        );
                        synced_key = Some(key.clone());
                        if !last_error.is_empty() {
                            last_error.clear();
                            let _ = tx.send(FirewallUiMessage::DnsBypassSyncError(String::new()));
                        }
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(error) => {
                        if error != last_error {
                            last_error = error.clone();
                            let _ = tx.send(FirewallUiMessage::DnsBypassSyncError(error));
                        }
                    }
                }
            } else if !needs_sync && synced_key.as_ref() != Some(&key) {
                synced_key = Some(key.clone());
            }
            if profiling {
                eprintln!(
                    "profile ts_unix_ms={} subject=dns-bypass total_us={} db_poll_us={} sync_us={} sync_attempted={} needs_sync={} retry_due={}",
                    snm_app::profile::unix_millis(),
                    snm_app::profile::micros_since(total_started),
                    db_poll_us,
                    sync_us,
                    sync_attempted,
                    needs_sync,
                    retry_due,
                );
            }
            let pending_sync =
                synced_key.as_ref() != Some(&key) && (enabled || last_synced.starts_with("1:"));
            let retry_in = if pending_sync {
                let elapsed = last_attempt.map(|attempt| attempt.elapsed());
                Some(match elapsed {
                    Some(elapsed) if elapsed < retry_interval => retry_interval - elapsed,
                    _ => Duration::ZERO,
                })
            } else {
                None
            };
            let hidden = control.hidden.load(std::sync::atomic::Ordering::Relaxed);
            wait_for_firewall_state_change(state_revision, sync_wait_interval(hidden, retry_in));
        }
    });
}

pub fn dns_bypass_status_text(status: &snm_core::FirewallDaemonStatus) -> String {
    if !status.dns_bypass_enabled {
        return "DNS-bypass protection: off; applications can use any external resolver".into();
    }
    let exceptions = if status.dns_bypass_exceptions == 0 {
        String::new()
    } else {
        format!(
            "; {} destination exception(s)",
            status.dns_bypass_exceptions
        )
    };
    if status.dns_bypass_active {
        format!(
            "DNS-bypass protection: active — remote DNS on ports 53/853 is refused and well-known public DoH endpoints are blocked; the daemon resolver's own upstreams are exempted{exceptions}"
        )
    } else if !matches!(status.backend.as_str(), "linux-nftables") {
        format!(
            "DNS-bypass protection: configured, but the {} backend does not enforce it yet{exceptions}",
            status.backend
        )
    } else if !status.enabled {
        format!(
            "DNS-bypass protection: configured; enforcement starts when the firewall is enabled{exceptions}"
        )
    } else if !status.active {
        format!("DNS-bypass protection: configured; firewall currently inactive{exceptions}")
    } else {
        format!(
            "DNS-bypass protection: configured; enforcement starts once the daemon resolver is running on loopback and system DNS is verified to point at it{exceptions}"
        )
    }
}

pub fn firewall_error_message_for_display(error: &str) -> String {
    if error
        .trim_start()
        .starts_with("cannot connect to spacenetmond:")
    {
        return "The optional protection service is unavailable.\nSpace Net Monitor cannot show or change firewall, DNS filtering, or TLS-inspection protection right now. Your normal network access is not affected. If protection was already active, existing rules may still be active.\nChoose Install service, or start the service and then choose Refresh.".into();
    }
    error.to_string()
}

pub fn apply_firewall_rule_editor_control_state(
    app: &AppWindow,
    state: &FirewallRuleEditorControlState,
) {
    app.set_firewall_rule_editor_availability(FirewallRuleEditorAvailability {
        program_unavailable: state.program_unavailable_reason.into(),
        prompt_action_unavailable: state.prompt_action_unavailable_reason.into(),
        until_exit_unavailable: state.until_exit_unavailable_reason.into(),
        pin_unavailable: state.pin_unavailable_reason.into(),
    });
    if !state.pin_enabled && app.get_firewall_rule_edit_id().is_empty() {
        app.set_firewall_rule_program_pinned(false);
    }
}

pub fn threat_firewall_status_text(status: &snm_core::FirewallDaemonStatus) -> String {
    if !status.threat_firewall_enabled {
        return "Threat enforcement: off; IP/CIDR/IP:port/domain indicators are detection-only"
            .into();
    }
    let domains = if status.threat_firewall_domain_indicators == 0 {
        String::new()
    } else {
        format!(
            "; {} unique domain indicator(s) synchronized from {} enabled row(s) for daemon DNS/TLS paths",
            status.threat_firewall_domains, status.threat_firewall_domain_indicators
        )
    };
    if status.threat_firewall_indicators == 0 {
        return format!(
            "Threat enforcement: on, but no enabled numeric IP/CIDR/IP:port indicators are currently synchronized{domains}"
        );
    }
    let exceptions = if status.threat_firewall_forward_exceptions == 0 {
        String::new()
    } else {
        format!(
            "; {} routed source exception(s) skip threat drops for forwarded traffic only",
            status.threat_firewall_forward_exceptions
        )
    };
    if status.threat_firewall_active {
        let detail = match status.backend.as_str() {
            "linux-nftables" => format!(
                "numeric firewall active on Linux for local outbound, inbound, and routed traffic, {} numeric indicator(s), per-indicator hits attributed to feed rows",
                status.threat_firewall_indicators
            ),
            "windows-wfp" => format!(
                "numeric firewall active on Windows via bounded WFP drop filters for local outbound, inbound, and routed traffic, {} numeric indicator(s); per-indicator hits use bounded classification-drop event correlation and this backend is compile-checked but not runtime-validated",
                status.threat_firewall_indicators
            ),
            "macos-pf" => format!(
                "numeric firewall active on macOS via per-entry-accounted pf tables for local outbound, inbound, and routed traffic, {} numeric indicator(s); per-indicator hits use table-entry counters and this backend is compile-checked but not runtime-validated",
                status.threat_firewall_indicators
            ),
            backend => format!(
                "numeric firewall active via the {backend} backend, {} numeric indicator(s)",
                status.threat_firewall_indicators
            ),
        };
        format!("Threat enforcement: {detail}{domains}{exceptions}")
    } else if !matches!(
        status.backend.as_str(),
        "linux-nftables" | "windows-wfp" | "macos-pf"
    ) {
        format!(
            "Threat enforcement: configured for {} numeric indicator(s), but this {} backend does not enforce numeric indicators yet{domains}{exceptions}",
            status.threat_firewall_indicators, status.backend
        )
    } else if !status.enabled {
        format!(
            "Threat enforcement: configured for {} numeric indicator(s); numeric firewall enforcement starts when the firewall is enabled{domains}{exceptions}",
            status.threat_firewall_indicators
        )
    } else {
        format!(
            "Threat enforcement: configured for {} numeric indicator(s), numeric firewall currently inactive{domains}{exceptions}",
            status.threat_firewall_indicators
        )
    }
}

fn catalog_port_text(
    catalog: &crate::catalog::Catalog,
    port: u16,
    protocol: &str,
) -> Option<String> {
    catalog.lookup_port(port, protocol).map(|found| {
        if found.display_name.is_empty() {
            found.name
        } else {
            found.display_name
        }
    })
}

fn catalog_service_port_text(
    catalog: &crate::catalog::Catalog,
    service: &snm_core::InboundService,
) -> String {
    let Some(port) = service.ports.first().map(|range| range.start) else {
        return String::new();
    };
    let protocols: &[&str] = match service.protocol.as_str() {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "tcp_udp" => &["tcp", "udp"],
        _ => &[],
    };
    let names = protocols
        .iter()
        .filter_map(|protocol| catalog_port_text(catalog, port, protocol))
        .collect::<Vec<_>>();
    if names.is_empty() {
        String::new()
    } else {
        format!(" · catalog port: {}", names.join("/"))
    }
}

fn firewall_service_icon(
    service: &snm_core::InboundService,
    catalog: &crate::catalog::Catalog,
    preferences: crate::icons::IconPreferences,
) -> slint::Image {
    let catalog_match = service.ports.first().and_then(|range| {
        let protocols: &[&str] = match service.protocol.as_str() {
            "tcp" => &["tcp"],
            "udp" => &["udp"],
            "tcp_udp" => &["tcp", "udp"],
            _ => &[],
        };
        protocols
            .iter()
            .find_map(|protocol| catalog.lookup_port(range.start, protocol))
    });
    let category = catalog_match
        .as_ref()
        .map(|found| found.category.clone())
        .filter(|category| !category.trim().is_empty())
        .unwrap_or_else(|| match service.source {
            snm_core::InboundSource::Lan => "local".into(),
            _ => "service".into(),
        });
    if let Some(found) = catalog_match
        && preferences.show_brand_logos
        && !found.icon.trim().is_empty()
    {
        return crate::icons::catalog_or_category_icon(&found.icon, &category, preferences);
    }
    crate::icons::category_icon(&category)
}

fn firewall_service_detail(
    service: &snm_core::InboundService,
    catalog: &crate::catalog::Catalog,
) -> String {
    let ports = if service.ports.is_empty() {
        service.protocol.clone()
    } else {
        service
            .ports
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let source = match &service.source {
        snm_core::InboundSource::Anyone => "anyone".to_string(),
        snm_core::InboundSource::Lan => "LAN".to_string(),
        snm_core::InboundSource::Cidr { cidr } => cidr.clone(),
    };
    let interface = service.interface.as_deref().unwrap_or("all interfaces");
    format!(
        "{ports} · {source} · {interface}{}",
        catalog_service_port_text(catalog, service)
    )
}

fn process_scan_identity(pid: u32) -> (String, String, String) {
    if pid == 0 {
        return (
            "system/kernel".into(),
            "system/kernel".into(),
            String::new(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|name| name.trim().to_string())
            .ok()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("pid {pid}"));
        let path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
            .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())
            .unwrap_or_default();
        (format!("{name} ({pid})"), name, path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let name = format!("pid {pid}");
        (name.clone(), name, String::new())
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
fn scan_listen_sockets() -> Vec<FirewallListenSocket> {
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let protocols = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let Ok(sockets) = netstat2::get_sockets_info(flags, protocols) else {
        return rows;
    };
    for socket in sockets {
        let pid = socket.associated_pids.first().copied().unwrap_or(0);
        let (proto, ip, port, detail) = match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.state != TcpState::Listen {
                    continue;
                }
                (
                    "tcp",
                    tcp.local_addr.to_string(),
                    tcp.local_port,
                    "TCP listener".to_string(),
                )
            }
            ProtocolSocketInfo::Udp(udp) => (
                "udp",
                udp.local_addr.to_string(),
                udp.local_port,
                "open UDP endpoint".to_string(),
            ),
        };
        if port == 0 {
            continue;
        }
        let key = format!("{proto}:{port}");
        if !seen.insert(key.clone()) {
            continue;
        }
        let (process, process_name, process_path) = process_scan_identity(pid);
        rows.push(FirewallListenSocket {
            key,
            endpoint: format!("{ip}:{port}/{proto}"),
            process,
            detail,
            pid,
            process_name,
            process_path,
        });
    }
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    rows.truncate(200);
    rows
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
fn scan_listen_sockets() -> Vec<FirewallListenSocket> {
    Vec::new()
}

pub fn apply_listen_rows(app: &AppWindow, sockets: &[FirewallListenSocket]) {
    let rows = sockets
        .iter()
        .map(|socket| FirewallListenRow {
            key: socket.key.clone().into(),
            endpoint: socket.endpoint.clone().into(),
            process: socket.process.clone().into(),
            detail: socket.detail.clone().into(),
        })
        .collect::<Vec<_>>();
    app.set_firewall_listen_rows(ModelRc::new(VecModel::from(rows)));
}

fn parse_firewall_port_ranges(text: &str) -> Result<Vec<snm_core::PortRange>, String> {
    let mut ranges = Vec::new();
    for part in text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let (start, end) = if let Some((start, end)) = part.split_once('-') {
            (start.trim(), end.trim())
        } else {
            (part, part)
        };
        let start = start
            .parse::<u16>()
            .map_err(|_| format!("invalid firewall port {start:?}"))?;
        let end = end
            .parse::<u16>()
            .map_err(|_| format!("invalid firewall port {end:?}"))?;
        if start == 0 || start > end {
            return Err(format!("invalid firewall port range {part:?}"));
        }
        ranges.push(snm_core::PortRange { start, end });
    }
    if ranges.is_empty() {
        return Err("enter at least one TCP or UDP port".into());
    }
    Ok(ranges)
}

fn anyone_exposure_needs_confirmation(source_index: i32, confirmed: bool) -> bool {
    source_index == 1 && !confirmed
}

fn custom_firewall_service(
    name: &str,
    ports_text: &str,
    protocol_index: i32,
    source_index: i32,
    cidr: &str,
    interface: &str,
) -> Result<snm_core::InboundService, String> {
    let name = name.trim();
    if name.len() < 2 || name.len() > 48 {
        return Err("custom service names must be 2–48 characters".into());
    }
    let ports = parse_firewall_port_ranges(ports_text)?;
    let protocol = match protocol_index {
        1 => "udp",
        2 => "tcp_udp",
        _ => "tcp",
    }
    .to_string();
    let source = match source_index {
        1 => snm_core::InboundSource::Anyone,
        2 => {
            let value = cidr.trim();
            if value.is_empty() {
                return Err("enter the allowed CIDR range".into());
            }
            snm_core::InboundSource::Cidr { cidr: value.into() }
        }
        _ => snm_core::InboundSource::Lan,
    };
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in format!("{name}|{ports_text}|{protocol}|{cidr}").bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Ok(snm_core::InboundService {
        id: format!("custom-{hash:016x}"),
        name: name.into(),
        enabled: true,
        ports,
        protocol,
        source,
        interface: if interface.trim().is_empty() {
            None
        } else {
            Some(interface.trim().into())
        },
    })
}

fn inbound_service_covers_port(service: &snm_core::InboundService, port: u16) -> bool {
    service.enabled
        && matches!(service.protocol.as_str(), "tcp" | "tcp_udp")
        && service
            .ports
            .iter()
            .any(|range| port >= range.start && port <= range.end)
}

#[cfg(target_os = "linux")]
fn remote_session_ports_detected() -> Vec<u16> {
    const WATCHED_PORTS: [(&str, u16); 5] = [
        ("0016", 22),   // SSH
        ("0D3D", 3389), // RDP
        ("170C", 5900), // VNC
        ("170D", 5901),
        ("170E", 5902),
    ];
    let mut found = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() <= 3 || fields[3] != "01" {
                continue;
            }
            let Some((_, hex_port)) = fields[1].rsplit_once(':') else {
                continue;
            };
            for (hex, port) in WATCHED_PORTS {
                if hex_port.eq_ignore_ascii_case(hex) && !found.contains(&port) {
                    found.push(port);
                }
            }
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn remote_session_ports_detected() -> Vec<u16> {
    Vec::new()
}

fn firewall_ssh_cutoff_risk_for_detected_ports(
    firewall_enabled: bool,
    input_policy: &str,
    services: &[snm_core::InboundService],
    detected_ports: &[u16],
) -> bool {
    matches!(input_policy, "drop" | "reject")
        && firewall_enabled
        && detected_ports.iter().any(|port| {
            !services
                .iter()
                .any(|service| inbound_service_covers_port(service, *port))
        })
}

fn firewall_ssh_cutoff_risk(
    status: &snm_core::FirewallDaemonStatus,
    input_policy: &str,
    services: &[snm_core::InboundService],
) -> bool {
    firewall_ssh_cutoff_risk_for_detected_ports(
        status.enabled,
        input_policy,
        services,
        &remote_session_ports_detected(),
    )
}

fn parse_optional_firewall_port_ranges(text: &str) -> Result<Vec<snm_core::PortRange>, String> {
    if text.trim().is_empty() {
        Ok(Vec::new())
    } else {
        parse_firewall_port_ranges(text)
    }
}

fn firewall_rule_destination(text: &str) -> Result<Option<String>, String> {
    let value = text.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("any") {
        return Ok(None);
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Ok(Some(value.into()));
    }
    if let Some((ip_text, bits_text)) = value.split_once('/') {
        let ip = ip_text
            .parse::<std::net::IpAddr>()
            .map_err(|_| "enter an IP address, CIDR range, or any".to_string())?;
        let bits = bits_text
            .parse::<u8>()
            .map_err(|_| "invalid CIDR prefix length".to_string())?;
        if (ip.is_ipv4() && bits > 32) || (ip.is_ipv6() && bits > 128) {
            return Err("invalid CIDR prefix length".into());
        }
        return Ok(Some(value.into()));
    }
    let lower = value.trim_end_matches('.').to_ascii_lowercase();
    if matches!(lower.as_str(), "lan" | "localhost") {
        return Ok(Some(lower));
    }
    let (suffix, name) = if let Some(rest) = lower.strip_prefix("*.") {
        (true, rest)
    } else {
        (false, lower.as_str())
    };
    let valid = !name.is_empty()
        && name.len() <= 253
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('*')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        });
    if valid {
        return Ok(Some(if suffix {
            format!("*.{name}")
        } else {
            name.to_string()
        }));
    }
    Err("enter an IP, CIDR, hostname, *.domain, lan, localhost, or any".into())
}

fn firewall_user_name_valid(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn firewall_current_account_name() -> Result<String, String> {
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if firewall_user_name_valid(value) {
                return Ok(value.to_string());
            }
        }
    }
    #[cfg(unix)]
    {
        let output = std::process::Command::new("id")
            .arg("-un")
            .output()
            .map_err(|e| format!("could not determine the current user name: {e}"))?;
        if output.status.success() {
            let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if firewall_user_name_valid(&value) {
                return Ok(value);
            }
        }
    }
    Err("could not determine a valid current user name; choose Specific user".into())
}

fn firewall_system_account_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "SYSTEM"
    } else {
        "root"
    }
}

fn firewall_rule_user_from_form(app: &AppWindow) -> Result<Option<String>, String> {
    let user = match app.get_firewall_rule_user_index() {
        0 => None,
        1 => Some(firewall_current_account_name()?),
        2 => Some(firewall_system_account_name().to_string()),
        _ => {
            let value = app.get_firewall_rule_user_text().trim().to_string();
            if value.is_empty() {
                return Err(
                    "enter the account name or numeric uid for a specific-user rule".into(),
                );
            }
            if !firewall_user_name_valid(&value) {
                return Err(
                    "firewall user names may contain ASCII letters, digits, '_', '-' and '.' only"
                        .into(),
                );
            }
            Some(value)
        }
    };
    if user.is_some() && app.get_firewall_rule_direction_index() != 0 {
        return Err("user-scoped firewall rules are outbound-only".into());
    }
    Ok(user)
}

fn firewall_rule_from_form_with_destination(
    app: &AppWindow,
    existing: Option<&snm_core::FirewallRule>,
    existing_ids: &HashSet<String>,
    destination_text: &str,
) -> Result<snm_core::FirewallRule, String> {
    let destination = firewall_rule_destination(destination_text)?;
    let ports = parse_optional_firewall_port_ranges(&app.get_firewall_rule_ports())?;
    let protocol_index = app.get_firewall_rule_protocol_index();
    if !ports.is_empty() && !matches!(protocol_index, 1 | 2) {
        return Err("destination ports require TCP or UDP".into());
    }
    let interface = app.get_firewall_rule_interface().trim().to_string();
    if !interface.is_empty()
        && (interface.len() > 32
            || !interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')))
    {
        return Err("interface names may contain letters, digits, '_', '-' and '.' only".into());
    }
    let user = firewall_rule_user_from_form(app)?;
    let program_input = app.get_firewall_rule_program().trim().to_string();
    let program = if program_input.is_empty() {
        None
    } else {
        if program_input.len() > 4096 || program_input.bytes().any(|byte| byte < 0x20) {
            return Err("invalid application executable path".into());
        }
        if app.get_firewall_rule_direction_index() != 0 {
            return Err("per-application rules are currently outbound-only on Linux".into());
        }
        if !matches!(protocol_index, 1 | 2) {
            return Err(
                "per-application rules currently require TCP or UDP for reliable process attribution"
                    .into(),
            );
        }
        let canonical = std::fs::canonicalize(&program_input).map_err(|e| {
            format!("could not resolve application executable path {program_input:?}: {e}")
        })?;
        if !canonical.is_file() {
            return Err("the application rule target is not a file".into());
        }
        Some(canonical.to_string_lossy().into_owned())
    };
    let program_sha256 = if let Some(path) = program.as_deref()
        && app.get_firewall_rule_program_pinned()
    {
        use sha2::{Digest, Sha256};
        let bytes = std::fs::read(path).map_err(|e| {
            format!("could not read application executable for SHA-256 pinning: {e}")
        })?;
        Some(snm_core::hex_lower(Sha256::digest(bytes)))
    } else {
        None
    };
    if app.get_firewall_rule_lifetime_index() == 5 && program.is_none() {
        return Err(
            "until-app-exits rules require an exact application executable or script pin".into(),
        );
    }
    let mut group = app.get_firewall_rule_group().trim().to_string();
    if group.is_empty() {
        group = "User rules".into();
    }
    if group.len() > 64 || group.len() < 2 {
        return Err("rule group names must be 2–64 characters".into());
    }
    let note = app.get_firewall_rule_note().trim().to_string();
    if note.len() > 240 {
        return Err("rule notes are limited to 240 characters".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let mut id = existing
        .map(|rule| rule.id.clone())
        .unwrap_or_else(|| format!("user-{now:x}-{:x}", existing_ids.len()));
    while existing_ids.contains(&id) && existing.is_none_or(|rule| rule.id != id) {
        id.push('x');
    }
    Ok(snm_core::FirewallRule {
        id,
        enabled: existing.map(|rule| rule.enabled).unwrap_or(true),
        action: match app.get_firewall_rule_action_index() {
            0 => snm_core::RuleAction::Allow,
            2 => snm_core::RuleAction::Reject,
            3 => snm_core::RuleAction::Prompt,
            _ => snm_core::RuleAction::Block,
        },
        direction: match app.get_firewall_rule_direction_index() {
            1 => snm_core::RuleDirection::Inbound,
            2 => snm_core::RuleDirection::Both,
            _ => snm_core::RuleDirection::Outbound,
        },
        program_script: if existing.and_then(|rule| rule.program.as_deref()) == program.as_deref() {
            existing.and_then(|rule| rule.program_script.clone())
        } else {
            None
        },
        program_script_sha256: if existing.and_then(|rule| rule.program.as_deref())
            == program.as_deref()
        {
            existing.and_then(|rule| rule.program_script_sha256.clone())
        } else {
            None
        },
        program,
        program_sha256,
        remote_host: destination,
        remote_port: None,
        remote_ports: ports,
        protocol: match protocol_index {
            1 => Some("tcp".into()),
            2 => Some("udp".into()),
            3 => Some("icmp".into()),
            _ => None,
        },
        user,
        interface: (!interface.is_empty()).then_some(interface),
        lifetime: match app.get_firewall_rule_lifetime_index() {
            1 => snm_core::RuleLifetime::Timed { seconds: 5 * 60 },
            2 => snm_core::RuleLifetime::Timed { seconds: 60 * 60 },
            3 => snm_core::RuleLifetime::UntilReboot,
            4 => snm_core::RuleLifetime::Once,
            5 => snm_core::RuleLifetime::UntilAppExits,
            _ => snm_core::RuleLifetime::Permanent,
        },
        priority: if app.get_firewall_rule_priority_high() {
            snm_core::RulePriority::High
        } else {
            snm_core::RulePriority::Normal
        },
        group,
        note,
        created_unix_ms: existing.map(|rule| rule.created_unix_ms).unwrap_or(now),
        hit_count: existing.map(|rule| rule.hit_count).unwrap_or(0),
        lifetime_hit_baseline: existing.map(|rule| rule.lifetime_hit_baseline).unwrap_or(0),
        last_hit_unix_ms: existing.map(|rule| rule.last_hit_unix_ms).unwrap_or(0),
    })
}

fn firewall_rule_from_form(
    app: &AppWindow,
    existing: Option<&snm_core::FirewallRule>,
    existing_ids: &HashSet<String>,
) -> Result<snm_core::FirewallRule, String> {
    firewall_rule_from_form_with_destination(
        app,
        existing,
        existing_ids,
        &app.get_firewall_rule_destination(),
    )
}

fn firewall_rule_ports_text(rule: &snm_core::FirewallRule) -> String {
    let mut ports = rule
        .remote_ports
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}-{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>();
    if let Some(port) = rule.remote_port {
        let text = port.to_string();
        if !ports.contains(&text) {
            ports.push(text);
        }
    }
    if ports.is_empty() {
        "any".into()
    } else {
        ports.join(",")
    }
}

fn editable_firewall_ports_text(rule: &snm_core::FirewallRule) -> String {
    let text = firewall_rule_ports_text(rule);
    if text == "any" { String::new() } else { text }
}

fn firewall_rule_row(rule: &snm_core::FirewallRule) -> FirewallRuleRow {
    FirewallRuleRow {
        id: rule.id.clone().into(),
        action: match rule.action {
            snm_core::RuleAction::Allow => "allow",
            snm_core::RuleAction::Block => "block",
            snm_core::RuleAction::Reject => "reject",
            snm_core::RuleAction::Prompt => "prompt",
        }
        .into(),
        direction: match rule.direction {
            snm_core::RuleDirection::Outbound => "outbound",
            snm_core::RuleDirection::Inbound => "inbound",
            snm_core::RuleDirection::Both => "both",
        }
        .into(),
        destination: rule
            .remote_host
            .clone()
            .unwrap_or_else(|| "any".into())
            .into(),
        ports: firewall_rule_ports_text(rule).into(),
        protocol: rule.protocol.clone().unwrap_or_else(|| "any".into()).into(),
        interface: rule
            .interface
            .clone()
            .unwrap_or_else(|| "all interfaces".into())
            .into(),
        group: rule.group.clone().into(),
        note: rule.note.clone().into(),
        program: match (&rule.program, &rule.program_script) {
            (Some(program), Some(script)) => format!("{program} → {script}"),
            (Some(program), None) => program.clone(),
            _ => String::new(),
        }
        .into(),
        program_pinned: rule.program_sha256.is_some(),
        user: rule.user.clone().unwrap_or_default().into(),
        hits: compact_hit_count(rule.hit_count).into(),
        last_hit: firewall_last_hit_text(rule.last_hit_unix_ms).into(),
        enabled: rule.enabled,
        priority_high: rule.priority == snm_core::RulePriority::High,
    }
}

fn firewall_interface_names() -> Vec<String> {
    let mut names = vec!["Any".to_string()];
    let networks = sysinfo::Networks::new()
        .or_else(|_| sysinfo::Networks::new_with_refreshed_list())
        .ok();
    if let Some(networks) = networks {
        for (name, _) in &networks {
            let name = name.to_string_lossy().into_owned();
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Prefill the rule-editor interface selector using the same bounded local
/// interface list construction as the existing edit-rule path. This changes
/// only form state; saving remains the normal user-invoked rule flow.
pub fn prefill_firewall_rule_interface(app: &AppWindow, interface: &str) {
    app.set_firewall_rule_interface(interface.trim().into());
    set_firewall_interface_choices(app, interface.trim());
}

fn set_firewall_interface_choices(app: &AppWindow, selected: &str) {
    let mut names = firewall_interface_names();
    if !selected.is_empty() && !names.iter().any(|name| name == selected) {
        names.push(selected.to_string());
    }
    let index = if selected.is_empty() {
        0
    } else {
        names.iter().position(|name| name == selected).unwrap_or(0) as i32
    };
    let model = names
        .into_iter()
        .map(slint::SharedString::from)
        .collect::<Vec<_>>();
    app.set_firewall_interface_model(ModelRc::new(VecModel::from(model)));
    app.set_firewall_rule_interface_index(index);
}

fn catalog_service_expansion_text(entry: &crate::catalog::CatalogServiceEntry) -> String {
    let rendered = entry
        .domains
        .iter()
        .map(|(domain, suffix)| {
            if *suffix {
                format!("*.{domain}")
            } else {
                domain.clone()
            }
        })
        .collect::<Vec<_>>();
    let shown = rendered
        .iter()
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let more = rendered.len().saturating_sub(4);
    let summary = if entry.summary.is_empty() {
        String::new()
    } else {
        format!("{} — ", entry.summary.chars().take(80).collect::<String>())
    };
    format!(
        "{}{} expands to {} domain rule{}{}{}",
        summary,
        entry.display_name,
        rendered.len(),
        if rendered.len() == 1 { "" } else { "s" },
        if shown.is_empty() { "" } else { ": " },
        if more > 0 {
            format!("{shown}, +{more} more")
        } else {
            shown
        }
    )
}

pub fn set_firewall_catalog_service_choices(
    app: &AppWindow,
    entries: &[crate::catalog::CatalogServiceEntry],
) {
    let mut model = vec!["Manual destination".to_string()];
    model.extend(entries.iter().map(|entry| {
        if entry.category.is_empty() {
            entry.display_name.clone()
        } else {
            format!("{} — {}", entry.display_name, entry.category)
        }
    }));
    app.set_firewall_catalog_service_model(ModelRc::new(VecModel::from(
        model
            .into_iter()
            .map(slint::SharedString::from)
            .collect::<Vec<_>>(),
    )));
    app.set_firewall_catalog_service_index(0);
    app.set_firewall_catalog_service_expansion("".into());
}

fn clear_firewall_rule_form(app: &AppWindow) {
    app.set_firewall_rule_edit_id("".into());
    app.set_firewall_catalog_service_index(0);
    app.set_firewall_catalog_service_expansion("".into());
    app.set_firewall_rule_action_index(1);
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_protocol_index(1);
    app.set_firewall_rule_destination("".into());
    app.set_firewall_rule_ports("".into());
    app.set_firewall_rule_program("".into());
    app.set_firewall_rule_program_pinned(
        app.get_firewall_rule_editor_availability()
            .pin_unavailable
            .is_empty(),
    );
    app.set_firewall_rule_user_index(0);
    app.set_firewall_rule_user_text("".into());
    app.set_firewall_rule_interface("".into());
    set_firewall_interface_choices(app, "");
    app.set_firewall_rule_group("User rules".into());
    app.set_firewall_rule_note("".into());
    app.set_firewall_rule_priority_high(false);
}

fn replace_firewall_rules_async(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    rules: Vec<snm_core::FirewallRule>,
    success: String,
) {
    std::thread::spawn(move || match firewall_client::replace_rules(rules) {
        Ok(status) => {
            let clear_form = matches!(
                success.as_str(),
                "Firewall rule added" | "Firewall rule updated"
            );
            let _ = tx.send(FirewallUiMessage::Notice(success));
            if clear_form {
                let _ = tx.send(FirewallUiMessage::RuleSaved);
            }
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
        }
        Err(e) => {
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Could not update firewall rules: {e}"
            )));
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
        }
    });
}

fn firewall_group_action_async<F>(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    action: F,
    success: String,
) where
    F: FnOnce() -> Result<snm_core::FirewallDaemonStatus, String> + Send + 'static,
{
    std::thread::spawn(move || match action() {
        Ok(status) => {
            let _ = tx.send(FirewallUiMessage::Notice(success));
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
        }
        Err(e) => {
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Could not update firewall rule groups: {e}"
            )));
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
        }
    });
}

fn prepare_imported_rules(
    mut rules: Vec<snm_core::FirewallRule>,
    group_name: &str,
    now_unix_ms: u64,
) -> Vec<snm_core::FirewallRule> {
    for (index, rule) in rules.iter_mut().enumerate() {
        rule.id = format!("import-{now_unix_ms:x}-{index}");
        rule.enabled = false;
        rule.group = group_name.to_string();
        rule.created_unix_ms = now_unix_ms;
        rule.hit_count = 0;
        rule.last_hit_unix_ms = 0;
    }
    rules
}

fn unique_import_group_name(base: &str, existing: &[snm_core::FirewallRuleGroup]) -> String {
    let base = {
        let trimmed = base.trim();
        if trimmed.is_empty() {
            "Imported group"
        } else {
            trimmed
        }
    };
    let mut index = 0_u32;
    loop {
        let suffix = if index == 0 {
            " imported".to_string()
        } else {
            format!(" imported {}", index + 1)
        };
        let base_len = 96usize.saturating_sub(suffix.len());
        let mut shortened = base.chars().take(base_len).collect::<String>();
        while shortened.len() > base_len {
            shortened.pop();
        }
        let candidate = format!("{shortened}{suffix}");
        if !existing.iter().any(|group| group.name == candidate) {
            return candidate;
        }
        index = index.saturating_add(1);
    }
}

fn enforceable_status_rules(
    status: &snm_core::FirewallDaemonStatus,
) -> Vec<snm_core::FirewallRule> {
    status
        .rules
        .iter()
        .filter(|rule| {
            status
                .rule_groups
                .iter()
                .find(|group| group.name == rule.group)
                .is_none_or(|group| group.enabled)
        })
        .cloned()
        .collect()
}

fn rendered_macos_ruleset_text(status: &snm_core::FirewallDaemonStatus) -> String {
    let Ok(policy) = snm_core::FirewallInputPolicy::parse(&status.input_policy) else {
        return "Could not parse the daemon input policy".into();
    };
    let Ok(mode) = snm_core::FirewallMode::parse(&status.mode) else {
        return "Could not parse the daemon firewall mode".into();
    };
    // Indicator values are not part of the daemon status payload, so the
    // preview renders the anchor shape with an empty threat set and notes the
    // synchronized enforcement separately.
    let threat = snm_core::ThreatFirewallConfig {
        enabled: status.threat_firewall_enabled,
        ..Default::default()
    };
    match snm_fw::macos::render_pf_anchor_full(
        &enforceable_status_rules(status),
        policy,
        &status.inbound_services,
        mode,
        &status.essential_dns_upstreams,
        &snm_core::DnsAnswerSnapshot::new(),
        &status.forwarding,
        &threat,
    ) {
        Ok(render) => {
            let mut text = render.text;
            if status.threat_firewall_enabled && status.threat_firewall_indicators > 0 {
                text.push_str(&format!(
                    "\n# {} synchronized numeric threat indicator(s) are enforced as the <{}> table (plus per-port <{}*> tables for ip:port entries) at apply time; indicator values are not part of this preview.\n",
                    status.threat_firewall_indicators,
                    snm_fw::macos::MACOS_PF_THREAT_TABLE,
                    snm_fw::macos::MACOS_PF_THREAT_IPPORT_TABLE_PREFIX,
                ));
            }
            if render.diagnostics.truncated_entries > 0
                || !render.diagnostics.skipped_exceptions.is_empty()
            {
                text.push_str(
                    "\n# Some threat entries could not be enforced; see daemon status warnings.\n",
                );
            }
            text.push_str("\n# The daemon installs this as the project-owned pf anchor and only maintains the marked anchor reference in /etc/pf.conf.\n");
            text.push_str("# The pf backend and its pfctl label counters are compile-checked but not runtime-validated on macOS.\n");
            text
        }
        Err(e) => format!("Could not render the pf anchor: {e}"),
    }
}

fn rendered_windows_ruleset_text(status: &snm_core::FirewallDaemonStatus) -> String {
    let mut text = format!(
        "SpaceNetMon Windows WFP policy projection\n\
         WFP is object-based rather than file-based, so there is no exact text ruleset to render.\n\
         Backend: {} · active: {} · input policy: {} · mode: {}\n\
         The daemon owns its provider/sublayer and creates ALE connect/recv-accept filters.\n\
         Outbound Reject rules are enforced as immediate socket-call refusals (an ALE block fails the\n\
         connect/send call inside the calling process); on Windows that is identical to outbound Block.\n\
         Ask mode, Prompt rules, inbound Reject, script-scoped rules, and once/until-app-exits\n\
         lifetimes are unsupported and are rejected at edit time; executable SHA-256 pins are verified\n\
         against the on-disk binary at each apply and unverified pins leave the rule unenforced.\n\n",
        status.backend, status.active, status.input_policy, status.mode
    );
    let rules = enforceable_status_rules(status);
    text.push_str(&format!(
        "Enabled enforceable user rules: {}\n",
        rules.iter().filter(|rule| rule.enabled).count()
    ));
    for rule in rules.iter().filter(|rule| rule.enabled) {
        let reject_note = if matches!(rule.action, snm_core::RuleAction::Reject)
            && matches!(rule.direction, snm_core::RuleDirection::Outbound)
        {
            " (reject: immediate refusal)"
        } else {
            ""
        };
        text.push_str(&format!(
            "- {:?} {:?} {:?} destination={} ports={} program={} user={} interface={}{}\n",
            rule.action,
            rule.direction,
            rule.protocol.as_deref().unwrap_or("any"),
            rule.remote_host.as_deref().unwrap_or("any"),
            firewall_rule_ports_text(rule),
            rule.program.as_deref().unwrap_or("any"),
            rule.user.as_deref().unwrap_or("any"),
            rule.interface.as_deref().unwrap_or("any"),
            reject_note,
        ));
    }
    text.push_str(&format!(
        "\nEnabled inbound services: {}\n",
        status
            .inbound_services
            .iter()
            .filter(|service| service.enabled)
            .count()
    ));
    text.push_str(&format!(
        "Essential DNS upstream allows: {}\n",
        status.essential_dns_upstreams.len()
    ));
    if status.forwarding.enabled {
        text.push_str("Forwarding is enabled; Drop is enforced globally, Reject is unsupported, and zone traffic counters are not implemented on Windows.\n");
    }
    text.push_str("\nFor machine-level WFP object inspection, use Windows' administrative WFP tools; SpaceNetMon never modifies unrelated filters.\n");
    text
}

fn rendered_ruleset_text(status: &snm_core::FirewallDaemonStatus) -> String {
    if cfg!(target_os = "linux") {
        let Ok(policy) = snm_core::FirewallInputPolicy::parse(&status.input_policy) else {
            return "Could not parse the daemon input policy".into();
        };
        let Ok(mode) = snm_core::FirewallMode::parse(&status.mode) else {
            return "Could not parse the daemon firewall mode".into();
        };
        let mut text =
            match snm_fw::linux::render_nftables_script_request(snm_fw::linux::NftRenderRequest {
                table: snm_fw::LINUX_NFT_TABLE,
                rules: &enforceable_status_rules(status),
                input_policy: policy,
                inbound_services: &status.inbound_services,
                prompt_fail_open: status.prompt_fail_open,
                mode,
                essential_dns_upstreams: &status.essential_dns_upstreams,
                forwarding: Some(&status.forwarding),
                dns_bypass: Some(&status.dns_bypass),
                // The daemon renders bypass rejects only while the loopback
                // resolver gate holds; `dns_bypass_active` is the only status
                // signal for that runtime condition.
                dns_bypass_local_dns_ready: status.dns_bypass_active,
                ..Default::default()
            }) {
                Ok(script) => script,
                Err(e) => format!("Could not render the nftables ruleset: {e}"),
            };
        if status.dns_bypass_enabled && !status.dns_bypass_active {
            text.push_str(
                "\n\n# DNS-bypass protection is configured but not enforcing: its port-53/853 rejects render only while the daemon resolver owns system DNS.\n",
            );
        }
        text.push_str("\n\n# Other host nftables rules (read-only; SpaceNetMon never modifies them).\n# A drop in any of these tables remains final even when SpaceNetMon allows traffic.\n");
        if !status.external_firewall.objects.is_empty() {
            text.push_str("# Detected external forwarding/NAT inventory:\n");
            for object in &status.external_firewall.objects {
                text.push_str(&format!(
                    "#   {} · {} · {} · {}\n",
                    object.implementation, object.kind, object.object, object.detail
                ));
            }
        }
        for flowtable in status
            .external_firewall
            .flowtables
            .iter()
            .filter(|flowtable| !flowtable.forward_chains.is_empty())
        {
            text.push_str(&format!(
                "# WARNING: flowtable {} {} {} is referenced by {}; offloaded forwarded flows may bypass userspace/NFQUEUE observability or enforcement. Detected read-only; not disabled.\n",
                flowtable.family,
                flowtable.table,
                flowtable.name,
                flowtable.forward_chains.join(", ")
            ));
        }
        if status.external_firewall.truncated {
            text.push_str("# WARNING: the bounded external-ruleset analysis was truncated; additional forwarding, NAT, or flowtable objects may exist.\n");
        }
        if status.other_ruleset.is_empty() {
            text.push_str("# not read yet\n");
        } else {
            text.push_str(&status.other_ruleset);
            text.push('\n');
        }
        text
    } else if cfg!(target_os = "macos") {
        rendered_macos_ruleset_text(status)
    } else if cfg!(target_os = "windows") {
        rendered_windows_ruleset_text(status)
    } else {
        "Firewall enforcement is not implemented on this platform yet.".into()
    }
}

pub use snm_app::security::ThreatIndicatorSourceMap;

/// Canonical user-facing wording for an exact firewall-rule decision. All
/// surfaces use this helper so they cannot drift into different taxonomies.
pub fn firewall_rule_decision_text(
    action: snm_core::RuleAction,
    rule_id: &str,
    group: &str,
) -> String {
    let action = match action {
        snm_core::RuleAction::Allow => "allow",
        snm_core::RuleAction::Block => "block",
        snm_core::RuleAction::Reject => "reject",
        snm_core::RuleAction::Prompt => "Ask",
    };
    format!("{action} rule \"{rule_id}\" in group \"{group}\"")
}

fn threat_indicator_decision_text(
    subject: &str,
    threat_sources: &ThreatIndicatorSourceMap,
) -> String {
    let mut parts = Vec::new();
    for indicator in subject
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let Some((kind, value)) = indicator.split_once(':') else {
            parts.push(format!(
                "threat indicator {indicator:?} (malformed attribution; exact list unavailable)"
            ));
            continue;
        };
        let mut sources = threat_sources
            .get(&(kind.to_string(), value.to_string()))
            .map(|info| info.sources.clone())
            .unwrap_or_default();
        sources.sort();
        sources.dedup();
        if sources.is_empty() {
            parts.push(format!(
                "threat indicator {kind}:{value} (synchronized feed row unavailable; exact list unknown)"
            ));
        } else {
            let quoted = sources
                .iter()
                .map(|source| format!("\"{source}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let ambiguity = if sources.len() > 1 {
                " — duplicate synchronized indicators are indistinguishable in kernel set attribution"
            } else {
                ""
            };
            parts.push(format!(
                "threat indicator {kind}:{value} from synchronized threat list(s) {quoted}{ambiguity}"
            ));
        }
    }
    if parts.is_empty() {
        "a threat-indicator decision whose exact indicator evidence is unavailable".into()
    } else {
        parts.join("; ")
    }
}

#[cfg(target_os = "linux")]
fn live_process_path_matches(pid: u32, expected: &str) -> bool {
    pid != 0
        && std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|path| {
                let path = path.to_string_lossy().into_owned();
                path.strip_suffix(" (deleted)").unwrap_or(&path).to_string()
            })
            .is_some_and(|actual| actual == expected)
}

#[cfg(not(target_os = "linux"))]
fn live_process_path_matches(_pid: u32, _expected: &str) -> bool {
    false
}

/// Find recorded blocked evidence for the exact live connection tuple. The
/// local address/port and process evidence must agree when present; without
/// that tuple evidence the connection explanation is intentionally unknown.
pub fn exact_blocked_event_for_connection<'a>(
    status: &'a snm_core::FirewallDaemonStatus,
    conn: &crate::models::Connection,
) -> Option<&'a snm_core::FirewallBlockedConnection> {
    let mut matches = status
        .blocked
        .iter()
        .filter(|event| {
            event.direction == "outbound"
                && conn.remote_port != 0
                && event.destination == conn.remote_ip
                && event.destination_port == Some(conn.remote_port)
                && event.protocol.eq_ignore_ascii_case(&conn.proto)
                && !event.source.is_empty()
                && event.source == conn.local_ip
                && event.source_port == Some(conn.local_port)
        })
        .filter(|event| {
            let pid_matches = matches!((event.pid, conn.pid), (Some(event_pid), conn_pid) if conn_pid != 0 && event_pid == conn_pid);
            let path_matches = event.process_path.as_deref().is_some_and(|path| {
                (!conn.exe.is_empty() && path == conn.exe)
                    || (pid_matches && live_process_path_matches(conn.pid, path))
            });
            match event.pid {
                Some(_) => pid_matches && (event.process_path.is_none() || path_matches),
                None => path_matches,
            }
        });
    let event = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(event)
}

/// Exact fixed Essentials accept that can be proved from local socket facts.
/// These rules are deliberately named as protected essentials rather than as
/// user rules.
pub fn protected_essential_decision(
    status: &snm_core::FirewallDaemonStatus,
    conn: &crate::models::Connection,
) -> Option<String> {
    let ip = conn.remote_ip.parse::<std::net::IpAddr>().ok();
    if conn.state.eq_ignore_ascii_case("established") {
        return Some(
            "the protected Essentials established/related accept rule for current packets; the original new-connection evidence is unavailable".into(),
        );
    }
    if ip.is_some_and(|ip| ip.is_loopback()) || conn.remote_host == "localhost" {
        return Some("the protected Essentials loopback accept rule".into());
    }
    if let Some(ip) = ip {
        for upstream in &status.essential_dns_upstreams {
            let protocol_matches = upstream.protocol == "tcp_udp"
                || upstream.protocol.eq_ignore_ascii_case(&conn.proto);
            let masked_by_dns_bypass =
                status.dns_bypass_active && matches!(upstream.address.port(), 53 | 853);
            if upstream.address.ip() == ip
                && upstream.address.port() == conn.remote_port
                && protocol_matches
                && !masked_by_dns_bypass
            {
                return Some(format!(
                    "the protected Essentials DNS-upstream accept for {}:{}",
                    upstream.address.ip(),
                    upstream.address.port()
                ));
            }
        }
    }
    if matches!(conn.proto.to_ascii_lowercase().as_str(), "udp" | "udp6")
        && matches!((conn.local_port, conn.remote_port), (68, 67) | (546, 547))
    {
        return Some("the protected Essentials DHCP accept rule".into());
    }
    None
}

/// Exact decision explanation for a recorded blocked event. Compatibility
/// rows or missing daemon evidence are deliberately reported as unknown;
/// configuration is never searched for a "likely" rule here.
pub fn blocked_decision_explanation(
    _status: &snm_core::FirewallDaemonStatus,
    event: &snm_core::FirewallBlockedConnection,
    threat_sources: &ThreatIndicatorSourceMap,
) -> String {
    let legacy_rule = event
        .rule_id
        .as_deref()
        .filter(|rule_id| !rule_id.is_empty());
    let kind = if event.decision_kind.is_empty() {
        if legacy_rule.is_some() { "rule" } else { "" }
    } else {
        event.decision_kind.as_str()
    };
    match kind {
        "rule" => {
            let rule_id = if event.decision_subject.is_empty() {
                legacy_rule.unwrap_or("")
            } else {
                event.decision_subject.as_str()
            };
            if rule_id.is_empty() {
                return "unknown; the recorded rule identifier is unavailable".into();
            }
            let recorded_action = match event.decision_rule_action.as_str() {
                "allow" => Some(snm_core::RuleAction::Allow),
                "block" => Some(snm_core::RuleAction::Block),
                "reject" => Some(snm_core::RuleAction::Reject),
                "ask" => Some(snm_core::RuleAction::Prompt),
                _ => None,
            };
            if let (Some(action), false) = (recorded_action, event.decision_rule_group.is_empty()) {
                firewall_rule_decision_text(action, rule_id, &event.decision_rule_group)
            } else if !event.decision_rule_action.is_empty()
                || !event.decision_rule_group.is_empty()
            {
                format!(
                    "firewall rule \"{rule_id}\" (decision-time action/group evidence is incomplete: action {:?}, group {:?})",
                    if event.decision_rule_action.is_empty() {
                        "unavailable"
                    } else {
                        event.decision_rule_action.as_str()
                    },
                    if event.decision_rule_group.is_empty() {
                        "unavailable"
                    } else {
                        event.decision_rule_group.as_str()
                    }
                )
            } else {
                format!(
                    "firewall rule \"{rule_id}\" (legacy/incomplete evidence; decision-time action and group are unavailable)"
                )
            }
        }
        "mode_default" => match event.decision_subject.as_str() {
            "silent_deny" => "the silent-deny outbound mode default".into(),
            "ask" => "the Ask-mode outbound default".into(),
            "silent_allow" => "the silent-allow outbound mode default".into(),
            "" => "an outbound mode default whose exact mode is unavailable".into(),
            other => format!("the outbound mode default {other:?}"),
        },
        "input_policy" => match event.decision_subject.as_str() {
            "drop" => "the inbound input policy Drop".into(),
            "reject" => "the inbound input policy Reject".into(),
            "allow_all" => "the inbound input policy Allow all".into(),
            "" => "an inbound input policy whose exact value is unavailable".into(),
            other => format!("the inbound input policy {other:?}"),
        },
        "threat_indicator" => {
            threat_indicator_decision_text(&event.decision_subject, threat_sources)
        }
        "interactive_deny" => format!(
            "an interactive deny decision ({})",
            if event.decision_subject.is_empty() {
                event.decision_source.as_str()
            } else {
                event.decision_subject.as_str()
            }
        ),
        "ask_timeout_fallback" => {
            if event.decision_subject.is_empty() {
                "the Ask-mode timeout fallback (exact timeout unavailable; deny once)".into()
            } else {
                format!(
                    "the Ask-mode timeout fallback after {} seconds (deny once; no permanent rule was created)",
                    event.decision_subject
                )
            }
        }
        "ask_overflow_fallback" => {
            "the Ask-mode queue-overflow fallback (deny once; no permanent rule was created)".into()
        }
        "test" => "a test decision record".into(),
        _ => {
            if event.decision_source.is_empty() {
                "unknown; enforcement decision evidence is unavailable".into()
            } else {
                format!(
                    "unknown or legacy decision evidence ({})",
                    event.decision_source
                )
            }
        }
    }
}

fn compact_hit_count(count: u64) -> String {
    if count < 1_000 {
        count.to_string()
    } else if count < 10_000 {
        format!("{:.1}k", count as f64 / 1_000.0)
    } else if count < 1_000_000 {
        format!("{}k", count / 1_000)
    } else if count < 10_000_000 {
        format!("{:.1}m", count as f64 / 1_000_000.0)
    } else {
        format!("{}m", count / 1_000_000)
    }
}

fn firewall_last_hit_text(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "never".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(unix_ms);
    let age_seconds = now.saturating_sub(unix_ms) / 1000;
    if age_seconds < 90 {
        "just now".into()
    } else if age_seconds < 3_600 {
        format!("{}m ago", age_seconds / 60)
    } else if age_seconds < 86_400 {
        format!("{}h ago", age_seconds / 3_600)
    } else {
        format!("{}d ago", age_seconds / 86_400)
    }
}

fn short_unix_time(unix_ms: u64) -> String {
    const FMT_HMS: &[time::format_description::FormatItem<'static>] =
        time::macros::format_description!("[hour]:[minute]:[second]");
    time::OffsetDateTime::from_unix_timestamp_nanos(unix_ms as i128 * 1_000_000)
        .ok()
        .and_then(|dt| dt.format(FMT_HMS).ok())
        .unwrap_or_default()
}

fn forwarding_policy_index(policy: snm_core::ForwardingPolicy) -> i32 {
    match policy {
        snm_core::ForwardingPolicy::Drop => 1,
        snm_core::ForwardingPolicy::Reject => 2,
        snm_core::ForwardingPolicy::Accept => 0,
    }
}

fn forwarding_policy_from_index(index: i32) -> snm_core::ForwardingPolicy {
    match index {
        1 => snm_core::ForwardingPolicy::Drop,
        2 => snm_core::ForwardingPolicy::Reject,
        _ => snm_core::ForwardingPolicy::Accept,
    }
}

fn parse_forwarding_interfaces(text: &str) -> Vec<String> {
    let mut interfaces = Vec::<String>::new();
    for interface in text
        .split(',')
        .map(str::trim)
        .filter(|interface| !interface.is_empty())
    {
        if !interfaces.iter().any(|existing| existing == interface) {
            interfaces.push(interface.to_string());
        }
    }
    interfaces
}

fn parse_lan_dns_subnets(text: &str) -> Vec<String> {
    let mut subnets = Vec::<String>::new();
    for subnet in text
        .split([',', ';', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|subnet| !subnet.is_empty())
    {
        if !subnets.iter().any(|existing| existing == subnet) {
            subnets.push(subnet.to_string());
        }
    }
    subnets
}

fn send_lan_dns_config_async(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    config: snm_core::LanDnsConfig,
) {
    std::thread::spawn(move || match firewall_client::set_lan_dns_config(config) {
        Ok(status) => {
            let _ = tx.send(FirewallUiMessage::Notice(
                "LAN DNS configuration updated".into(),
            ));
            let _ = tx.send(FirewallUiMessage::LanDnsSaved);
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
        }
        Err(e) => {
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Could not update LAN DNS: {e}"
            )));
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
        }
    });
}

fn send_forwarding_config_async(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    config: snm_core::FirewallForwardingConfig,
    success: String,
    zone_saved: bool,
) {
    std::thread::spawn(
        move || match firewall_client::set_forwarding_config(config) {
            Ok(status) => {
                let _ = tx.send(FirewallUiMessage::Notice(success));
                if zone_saved {
                    let _ = tx.send(FirewallUiMessage::ForwardingZoneSaved);
                }
                let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            }
            Err(e) => {
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Could not update forwarding zones: {e}"
                )));
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            }
        },
    );
}

fn send_forwarded_device_rules_async(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    rules: Vec<snm_core::ForwardedDeviceRule>,
    success: String,
    form_saved: bool,
) {
    std::thread::spawn(
        move || match firewall_client::replace_forwarded_device_rules(rules) {
            Ok(status) => {
                let _ = tx.send(FirewallUiMessage::Notice(success));
                if form_saved {
                    let _ = tx.send(FirewallUiMessage::DeviceRuleSaved);
                }
                let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            }
            Err(e) => {
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Could not update forwarded-device rules: {e}"
                )));
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            }
        },
    );
}

fn forwarding_bytes_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0_usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn forwarding_counter_text(packets: u64, bytes: u64) -> String {
    format!("{packets} pkt · {}", forwarding_bytes_text(bytes))
}

fn forwarding_traffic_detail_text(status: &snm_core::FirewallDaemonStatus) -> String {
    let traffic = &status.forwarding_traffic;
    let mut detail = traffic.detail.clone();
    if traffic.available {
        if !detail.is_empty() && !detail.ends_with(['.', '!']) {
            detail.push('.');
        }
        if !detail.is_empty() {
            detail.push(' ');
        }
        detail.push_str(&format!(
            "Tracking {} forwarded-device address(es); showing at most {} by byte volume.",
            traffic.tracked_devices, traffic.top_talker_limit
        ));
        if traffic.top_talker_set_full {
            detail.push_str(
                " A dynamic set is full, so additional devices may be absent until idle entries expire.",
            );
        }
        if traffic.scanned_unix_ms > 0 {
            detail.push_str(&format!(
                " Last kernel read at {} UTC.",
                short_unix_time(traffic.scanned_unix_ms)
            ));
        }
    }
    detail
}

fn app_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn forwarded_device_rule_expiry_text(rule: &snm_core::ForwardedDeviceRule) -> String {
    let now = app_now_unix_ms();
    match rule.expiry {
        snm_core::ForwardedDeviceRuleExpiry::Never => "never".into(),
        snm_core::ForwardedDeviceRuleExpiry::UntilReboot => "until reboot".into(),
        snm_core::ForwardedDeviceRuleExpiry::At { unix_ms } => {
            if unix_ms <= now {
                "expiring now".into()
            } else {
                let minutes = (unix_ms - now) / 60_000;
                if minutes >= 120 {
                    format!("{} h left", minutes / 60)
                } else if minutes >= 1 {
                    format!("{minutes} min left")
                } else {
                    format!("{} s left", (unix_ms - now) / 1000)
                }
            }
        }
    }
}

fn forwarded_device_rule_scope_text(rule: &snm_core::ForwardedDeviceRule) -> String {
    let mut parts = vec![
        rule.destination
            .clone()
            .unwrap_or_else(|| "any remote".into()),
    ];
    if let Some(protocol) = rule.protocol.as_deref() {
        parts.push(protocol.to_string());
    }
    if !rule.remote_ports.is_empty() {
        parts.push(format!(
            "ports {}",
            rule.remote_ports
                .iter()
                .map(|range| {
                    if range.start == range.end {
                        range.start.to_string()
                    } else {
                        format!("{}-{}", range.start, range.end)
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    parts.join(" · ")
}

fn forwarded_device_rule_path_text(rule: &snm_core::ForwardedDeviceRule) -> String {
    if let Some(zone) = rule.zone_id.as_deref() {
        format!("zone {zone}")
    } else if let Some(interface) = rule.interface.as_deref() {
        interface.to_string()
    } else {
        "any interface".into()
    }
}

fn forwarded_device_rule_identity_text(rule: &snm_core::ForwardedDeviceRule) -> String {
    let identity = if rule.is_mac_matched() {
        format!("MAC {}", rule.device_mac.clone().unwrap_or_default())
    } else {
        format!("IP {}", rule.device_ips.join(", "))
    };
    if rule.device_mac.is_some() && !rule.device_ips.is_empty() {
        format!("{identity} (snapshot also has the other address family evidence)")
    } else {
        identity
    }
}

fn parse_forwarded_device_ips(text: &str) -> Result<Vec<String>, String> {
    let mut ips = Vec::new();
    for part in text
        .split([',', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let ip = part
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("invalid device IP snapshot {part:?}"))?;
        if !ips.iter().any(|existing| existing == &ip.to_string()) {
            ips.push(ip.to_string());
        }
    }
    Ok(ips)
}

fn forwarded_device_form_scope(text: &str) -> Result<Option<String>, String> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("any") {
        return Ok(None);
    }
    let network = text
        .parse::<ipnet::IpNet>()
        .map_err(|_| format!("invalid remote endpoint/subnet {text:?}"))?;
    let network = network.trunc();
    if network.prefix_len() == 0 {
        return Err(
            "a default-route remote scope is equivalent to everything; leave Scope empty instead"
                .into(),
        );
    }
    Ok(Some(network.to_string()))
}

fn forwarded_device_form_expiry(index: i32) -> snm_core::ForwardedDeviceRuleExpiry {
    let now = app_now_unix_ms();
    match index {
        1 => snm_core::ForwardedDeviceRuleExpiry::At {
            unix_ms: now.saturating_add(15 * 60 * 1000),
        },
        2 => snm_core::ForwardedDeviceRuleExpiry::At {
            unix_ms: now.saturating_add(60 * 60 * 1000),
        },
        3 => snm_core::ForwardedDeviceRuleExpiry::At {
            unix_ms: now.saturating_add(24 * 60 * 60 * 1000),
        },
        4 => snm_core::ForwardedDeviceRuleExpiry::UntilReboot,
        _ => snm_core::ForwardedDeviceRuleExpiry::Never,
    }
}

fn forwarded_device_form_zone(
    app: &AppWindow,
    status: &snm_core::FirewallDaemonStatus,
) -> Option<String> {
    let index = app.get_firewall_device_rule_zone_index();
    if index <= 0 {
        return None;
    }
    status
        .forwarding
        .zones
        .get((index - 1) as usize)
        .map(|zone| zone.id.clone())
}

fn forwarded_device_form_rule(
    app: &AppWindow,
    status: &snm_core::FirewallDaemonStatus,
) -> Result<snm_core::ForwardedDeviceRule, String> {
    let edit_id = app.get_firewall_device_rule_edit_id().to_string();
    let existing = status
        .forwarding
        .device_rules
        .iter()
        .find(|rule| rule.id == edit_id)
        .cloned();
    let now = app_now_unix_ms();
    let device_ref = app.get_firewall_device_rule_device_ref().trim().to_string();
    if device_ref.is_empty() {
        return Err(
            "choose a device from Network graph or a recent forwarded-device row first".into(),
        );
    }
    let match_by = if app.get_firewall_device_rule_match_index() == 1 {
        snm_core::ForwardedDeviceMatchBy::Mac
    } else {
        snm_core::ForwardedDeviceMatchBy::Ip
    };
    let protocol = match app.get_firewall_device_rule_protocol_index() {
        1 => Some("tcp".to_string()),
        2 => Some("udp".to_string()),
        3 => Some("icmp".to_string()),
        _ => None,
    };
    let ports_text = app.get_firewall_device_rule_ports();
    let remote_ports = if ports_text.trim().is_empty() {
        Vec::new()
    } else {
        parse_firewall_port_ranges(&ports_text)?
    };
    let zone_id = forwarded_device_form_zone(app, status);
    let interface = if zone_id.is_some() {
        None
    } else {
        let interface = app.get_firewall_device_rule_interface().trim().to_string();
        (!interface.is_empty() && !interface.eq_ignore_ascii_case("any")).then_some(interface)
    };
    let id = if edit_id.is_empty() {
        format!("fwdev-{now:x}")
    } else {
        edit_id.clone()
    };
    let mut rule = snm_core::ForwardedDeviceRule {
        id,
        device_ref,
        label: app.get_firewall_device_rule_label().trim().to_string(),
        device_mac: {
            let mac = app.get_firewall_device_rule_mac().trim().to_string();
            (!mac.is_empty()).then_some(mac)
        },
        device_ips: parse_forwarded_device_ips(&app.get_firewall_device_rule_ips())?,
        match_by,
        direction: match app.get_firewall_device_rule_direction_index() {
            1 => snm_core::ForwardedDeviceRuleDirection::To,
            2 => snm_core::ForwardedDeviceRuleDirection::Both,
            _ => snm_core::ForwardedDeviceRuleDirection::From,
        },
        action: match app.get_firewall_device_rule_action_index() {
            0 => snm_core::ForwardedDeviceRuleAction::Allow,
            2 => snm_core::ForwardedDeviceRuleAction::Reject,
            _ => snm_core::ForwardedDeviceRuleAction::Drop,
        },
        destination: forwarded_device_form_scope(&app.get_firewall_device_rule_scope())?,
        protocol,
        remote_ports,
        interface,
        zone_id,
        group: app.get_firewall_device_rule_group().trim().to_string(),
        expiry: forwarded_device_form_expiry(app.get_firewall_device_rule_expiry_index()),
        enabled: app.get_firewall_device_rule_enabled(),
        created_by: existing
            .as_ref()
            .map(|rule| rule.created_by.clone())
            .filter(|value| !value.is_empty())
            .or_else(|| firewall_current_account_name().ok())
            .unwrap_or_else(|| "local administrator".into()),
        created_unix_ms: existing
            .as_ref()
            .map(|rule| rule.created_unix_ms)
            .filter(|value| *value > 0)
            .unwrap_or(now),
        note: app.get_firewall_device_rule_note().trim().to_string(),
        hit_count: existing.as_ref().map(|rule| rule.hit_count).unwrap_or(0),
        last_hit_unix_ms: existing
            .as_ref()
            .map(|rule| rule.last_hit_unix_ms)
            .unwrap_or(0),
    };
    rule.normalize();
    rule.validate()?;
    Ok(rule)
}

fn backend_is_macos(backend: &str) -> bool {
    backend.contains("macos") || backend.contains("pf")
}

fn backend_is_windows(backend: &str) -> bool {
    backend.contains("windows") || backend.contains("wfp")
}

fn forwarded_device_rule_platform_error(
    rule: &snm_core::ForwardedDeviceRule,
    backend: &str,
) -> Option<String> {
    if backend_is_windows(backend) {
        if rule.is_mac_matched() {
            return Some(
                "Windows WFP forwarding filters cannot match MAC addresses; choose IP matching"
                    .into(),
            );
        }
        if matches!(rule.action, snm_core::ForwardedDeviceRuleAction::Reject) {
            return Some(
                "Windows forwarding cannot emit TCP resets/ICMP unreachable responses; use Drop"
                    .into(),
            );
        }
        if rule.protocol.is_some() || !rule.remote_ports.is_empty() {
            return Some(
                "Windows forwarding filters cannot match protocol or ports; clear that scope"
                    .into(),
            );
        }
    }
    if backend_is_macos(backend) && rule.is_mac_matched() {
        return Some(
            "macOS pf cannot match MAC addresses on routed traffic; choose IP matching".into(),
        );
    }
    if backend.contains("unavailable") || backend.contains("not implemented") {
        return Some(
            "forwarded-device enforcement is not implemented on this platform/backend".into(),
        );
    }
    None
}

fn forwarded_device_rule_warnings(
    rule: &snm_core::ForwardedDeviceRule,
    status: &snm_core::FirewallDaemonStatus,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if !status.forwarding.enabled {
        warnings.push("forwarding enforcement is off, so this rule is inactive".into());
    } else if !status.forwarding_detected {
        warnings.push(
            "no operating-system routing/Internet-sharing forwarding path is currently detected, so this rule has no forwarded traffic to match".into(),
        );
    }
    if !status.enabled || !status.active {
        warnings
            .push("the firewall daemon enforcement is not active, so this rule is inactive".into());
    }
    if matches!(rule.match_by, snm_core::ForwardedDeviceMatchBy::Ip) {
        warnings.push(
            "IP identity can change with DHCP and can be spoofed; if this address must stay with the device, reserve this address in your router — SpaceNetMon does not change router configuration".into(),
        );
    } else {
        warnings.push("MAC matching is direct-layer-2 evidence only; multi-hop paths and spoofing can defeat it".into());
        if let Some(mac) = rule.device_mac.as_deref()
            && snm_core::forwarded_device_mac_is_locally_administered(mac)
        {
            warnings.push(
                "the MAC is locally administered/randomized and is rejected by validation".into(),
            );
        }
    }
    if matches!(
        rule.action,
        snm_core::ForwardedDeviceRuleAction::Drop | snm_core::ForwardedDeviceRuleAction::Reject
    ) {
        let broad =
            rule.destination.is_none() && rule.protocol.is_none() && rule.remote_ports.is_empty();
        let common_management_port = matches!(rule.protocol.as_deref(), None | Some("tcp"))
            && (rule.remote_ports.is_empty()
                || rule.remote_ports.iter().any(|range| {
                    [22_u16, 3389, 5900, 5985, 5986]
                        .iter()
                        .any(|port| range.start <= *port && *port <= range.end)
                }));
        if broad {
            warnings.push(
                "lockout warning: this broad deny stops all routed traffic for the device and can cut a routed SSH/RDP/VNC management path; daemon safe-apply rollback is mandatory"
                    .into(),
            );
        } else if common_management_port {
            warnings.push(
                "lockout warning: this deny overlaps common SSH/RDP/VNC/WinRM management ports; confirm safe apply only after verifying access through another path"
                    .into(),
            );
        }
    }
    if let Some(error) = forwarded_device_rule_platform_error(rule, &status.backend) {
        warnings.push(error);
    }
    warnings
}

fn forwarded_device_rule_preview(
    rule: &snm_core::ForwardedDeviceRule,
    status: &snm_core::FirewallDaemonStatus,
) -> String {
    let mut lines = Vec::new();
    for warning in forwarded_device_rule_warnings(rule, status) {
        lines.push(format!("Warning: {warning}"));
    }
    let mut candidate_rules = status.forwarding.device_rules.clone();
    if let Some(existing) = candidate_rules
        .iter_mut()
        .find(|candidate| candidate.id == rule.id)
    {
        *existing = rule.clone();
    } else {
        candidate_rules.push(rule.clone());
    }
    let shadowed =
        snm_core::shadowed_forwarded_device_rule_ids(&candidate_rules, &status.forwarding.zones);
    if shadowed.iter().any(|id| id == &rule.id) {
        lines.push(
            "Warning: an earlier enabled device rule completely shadows this rule; it will never match while that ordering remains".into(),
        );
    } else {
        let shadows = candidate_rules
            .iter()
            .filter(|candidate| {
                shadowed.iter().any(|id| id == &candidate.id) && candidate.id != rule.id
            })
            .map(|candidate| candidate.label.clone())
            .collect::<Vec<_>>();
        if !shadows.is_empty() {
            lines.push(format!(
                "Ordering note: existing rule(s) shadowed in the resulting order: {}",
                shadows.join(", ")
            ));
        }
    }
    lines.push(format!(
        "Affects: {} ({}) · direction {} · action {} · scope {} · path {}. This controls only traffic routed through this computer; it cannot stop same-switch device-to-device traffic or another internet path.",
        rule.label,
        forwarded_device_rule_identity_text(rule),
        rule.direction.as_str(),
        rule.action.as_str(),
        forwarded_device_rule_scope_text(rule),
        forwarded_device_rule_path_text(rule)
    ));
    lines.push(format!(
        "Evaluation: forwarded-device rules run in list order, first match wins, before the zone/default forwarding policy. Group {:?}, created by {:?}; forgetting the Network-graph device does not change enforcement because this rule stores its MAC/IP snapshot.",
        rule.group, rule.created_by
    ));
    if let Some(error) = forwarded_device_rule_platform_error(rule, &status.backend) {
        lines.push(format!("Not enforceable here: {error}"));
        return lines.join("\n");
    }
    #[cfg(target_os = "linux")]
    match snm_fw::linux::render_forwarded_device_rule_lines(rule, &status.forwarding.zones) {
        Ok(rendered) if !rendered.is_empty() => {
            lines.push("Exact Linux nftables rule lines:".into());
            lines.extend(rendered.into_iter().map(|line| format!("  {line}")));
        }
        Ok(_) => lines.push("The disabled rule renders no nftables lines.".into()),
        Err(error) => lines.push(format!("Linux render error: {error}")),
    }
    #[cfg(target_os = "macos")]
    match snm_fw::macos::render_forwarded_device_pf_lines(rule, &status.forwarding.zones) {
        Ok(rendered) if !rendered.is_empty() => {
            lines.push("Exact macOS pf rule lines:".into());
            lines.extend(rendered.into_iter().map(|line| format!("  {line}")));
        }
        Ok(_) => lines.push("The disabled rule renders no pf lines.".into()),
        Err(error) => lines.push(format!("macOS render error: {error}")),
    }
    #[cfg(target_os = "windows")]
    {
        lines.push(
            "Windows WFP semantic preview: IP-only IPFORWARD filters in administrator order; interface conditions constrain the device-side ingress/egress interface. No MAC, protocol or port conditions exist at this WFP layer. Reject is unavailable; use Drop.".into(),
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    lines.push("No forwarded-device firewall backend is implemented on this platform.".into());
    lines.join("\n")
}

fn forwarded_device_row_for_rule(
    rule: &snm_core::ForwardedDeviceRule,
    shadowed: &HashSet<String>,
    status: &snm_core::FirewallDaemonStatus,
) -> FirewallDeviceRuleRow {
    FirewallDeviceRuleRow {
        id: rule.id.clone().into(),
        label: rule.label.clone().into(),
        direction: rule.direction.as_str().into(),
        action: rule.action.as_str().into(),
        scope: forwarded_device_rule_scope_text(rule).into(),
        interface_zone: forwarded_device_rule_path_text(rule).into(),
        group: rule.group.clone().into(),
        expiry: forwarded_device_rule_expiry_text(rule).into(),
        hits: format!("{} hits", rule.hit_count).into(),
        identity: forwarded_device_rule_identity_text(rule).into(),
        warning: {
            let inactive = if !status.enabled || !status.active {
                "inactive: firewall enforcement is off"
            } else if !status.forwarding.enabled {
                "inactive: forwarding is off"
            } else if status
                .rule_groups
                .iter()
                .any(|group| group.name == rule.group && !group.enabled)
            {
                "inactive: its rule group is disabled"
            } else if !status.forwarding_detected {
                "inactive: no operating-system routing/Internet-sharing forwarding path is currently detected"
            } else {
                ""
            };
            let mut warning = match (inactive.is_empty(), shadowed.contains(rule.id.as_str())) {
                (false, true) => format!("{inactive} · shadowed by an earlier enabled rule"),
                (false, false) => inactive.to_string(),
                (true, true) => "shadowed by an earlier enabled rule".into(),
                (true, false) => String::new(),
            };
            let rule_marker = format!("forwarded-device rule {:?}", rule.id);
            if let Some(interface_warning) = status.warnings.iter().find(|warning| {
                warning.contains(&rule_marker)
                    && warning.contains("outside the rule interface/zone")
            }) {
                if !warning.is_empty() {
                    warning.push_str(" · ");
                }
                warning.push_str(interface_warning);
            }
            warning.into()
        },
        enabled: rule.enabled,
    }
}

pub fn forwarded_device_rule_rows_for_device(device_ref: &str) -> Vec<FirewallDeviceRuleRow> {
    let Some(status) = LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
    else {
        return Vec::new();
    };
    let shadowed = snm_core::shadowed_forwarded_device_rule_ids(
        &status.forwarding.device_rules,
        &status.forwarding.zones,
    )
    .into_iter()
    .collect::<HashSet<_>>();
    status
        .forwarding
        .device_rules
        .iter()
        .filter(|rule| rule.device_ref == device_ref)
        .map(|rule| forwarded_device_row_for_rule(rule, &shadowed, &status))
        .collect()
}

fn forwarded_flow_device_address(event: &snm_core::FirewallBlockedConnection) -> Option<String> {
    fn lan_side(ip: &std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
            std::net::IpAddr::V6(ip) => {
                let segments = ip.segments();
                ip.is_loopback()
                    || (segments[0] & 0xfe00) == 0xfc00
                    || (segments[0] & 0xffc0) == 0xfe80
            }
        }
    }
    let source = event.source.parse::<std::net::IpAddr>().ok();
    let destination = event.destination.parse::<std::net::IpAddr>().ok();
    match (source, destination) {
        (Some(source), Some(destination)) => {
            if lan_side(&source) && !lan_side(&destination) {
                Some(source.to_string())
            } else if lan_side(&destination) && !lan_side(&source) {
                Some(destination.to_string())
            } else {
                Some(source.to_string())
            }
        }
        (Some(source), None) => Some(source.to_string()),
        (None, Some(destination)) => Some(destination.to_string()),
        (None, None) => None,
    }
}

fn forwarded_device_creation_prefers_mac(
    mac_supported: bool,
    normalized_mac: &str,
    mac_shared_with_other_devices: bool,
) -> bool {
    !normalized_mac.is_empty()
        && mac_supported
        && !mac_shared_with_other_devices
        && !snm_core::forwarded_device_mac_is_locally_administered(normalized_mac)
}

pub fn prepare_forwarded_device_rule_form(
    app: &AppWindow,
    device_ref: &str,
    label: &str,
    mac: &str,
    ips: &[String],
    interface: &str,
    mac_shared_with_other_devices: bool,
) {
    let normalized_mac = snm_core::normalize_forwarded_device_mac(mac).unwrap_or_default();
    let use_mac = forwarded_device_creation_prefers_mac(
        app.get_firewall_device_rule_mac_supported(),
        &normalized_mac,
        mac_shared_with_other_devices,
    );
    app.set_firewall_device_rule_edit_id("".into());
    app.set_firewall_device_rule_device_ref(device_ref.into());
    app.set_firewall_device_rule_label(label.into());
    app.set_firewall_device_rule_mac(normalized_mac.clone().into());
    app.set_firewall_device_rule_ips(ips.join(", ").into());
    app.set_firewall_device_rule_identity(
        format!(
            "{}{}{}",
            if ips.is_empty() {
                "no observed IP".into()
            } else {
                ips.join(", ")
            },
            if normalized_mac.is_empty() {
                String::new()
            } else if !use_mac && snm_core::forwarded_device_mac_is_locally_administered(&normalized_mac) {
                format!(
                    " · MAC {normalized_mac} is locally administered/randomized, so IP matching was selected"
                )
            } else if !use_mac && mac_shared_with_other_devices {
                format!(
                    " · MAC {normalized_mac} is shared by multiple observed devices or is a last-hop router, so IP matching was selected"
                )
            } else {
                format!(" · MAC {normalized_mac}")
            },
            if interface.trim().is_empty() {
                String::new()
            } else {
                format!(" · if {}", interface.trim())
            }
        )
        .into(),
    );
    app.set_firewall_device_rule_match_index(if use_mac { 1 } else { 0 });
    app.set_firewall_device_rule_direction_index(0);
    app.set_firewall_device_rule_action_index(1);
    app.set_firewall_device_rule_scope("".into());
    app.set_firewall_device_rule_protocol_index(0);
    app.set_firewall_device_rule_ports("".into());
    app.set_firewall_device_rule_interface(interface.trim().into());
    app.set_firewall_device_rule_zone("".into());
    app.set_firewall_device_rule_zone_index(0);
    app.set_firewall_device_rule_group("Devices".into());
    app.set_firewall_device_rule_expiry_index(0);
    app.set_firewall_device_rule_note("".into());
    app.set_firewall_device_rule_enabled(true);
    app.set_firewall_device_rule_preview("".into());
    if let Some(status) = LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
    {
        update_forwarded_device_rule_preview(app, &status);
    }
}

fn clear_forwarded_device_rule_form(app: &AppWindow) {
    app.set_firewall_device_rule_edit_id("".into());
    app.set_firewall_device_rule_device_ref("".into());
    app.set_firewall_device_rule_label("".into());
    app.set_firewall_device_rule_identity("No device selected".into());
    app.set_firewall_device_rule_mac("".into());
    app.set_firewall_device_rule_ips("".into());
    app.set_firewall_device_rule_match_index(0);
    app.set_firewall_device_rule_direction_index(0);
    app.set_firewall_device_rule_action_index(1);
    app.set_firewall_device_rule_scope("".into());
    app.set_firewall_device_rule_protocol_index(0);
    app.set_firewall_device_rule_ports("".into());
    app.set_firewall_device_rule_interface("".into());
    app.set_firewall_device_rule_zone("".into());
    app.set_firewall_device_rule_zone_index(0);
    app.set_firewall_device_rule_group("Devices".into());
    app.set_firewall_device_rule_expiry_index(0);
    app.set_firewall_device_rule_note("".into());
    app.set_firewall_device_rule_enabled(true);
    app.set_firewall_device_rule_preview("".into());
}

fn firewall_diagnostic_text(status: &snm_core::FirewallDaemonStatus) -> String {
    let enforcement_text = status
        .pf_enforcement
        .map(snm_app::service_install::text::enforcement_text);
    if !status.last_error.is_empty() {
        return enforcement_text.map_or_else(
            || status.last_error.clone(),
            |enforcement| format!("{enforcement} · {}", status.last_error),
        );
    }
    let install_path_warning = snm_app::service_install::text::ui_text(
        snm_app::service_install::text::DAEMON_INSTALL_PATH_INSECURE_KEY,
    );
    let include_install_path_warning = status.install_path_insecure
        && !status
            .warnings
            .iter()
            .any(|warning| warning == install_path_warning);
    let mut diagnostic = String::new();
    let mut push_warning = |warning: &str| {
        if !diagnostic.is_empty() {
            diagnostic.push_str(" · ");
        }
        diagnostic.push_str(warning);
    };
    if let Some(enforcement) = enforcement_text {
        push_warning(enforcement);
    }
    if include_install_path_warning {
        push_warning(install_path_warning);
    }
    for warning in &status.warnings {
        push_warning(warning);
    }
    diagnostic
}

pub fn apply_status(
    app: &AppWindow,
    status: &snm_core::FirewallDaemonStatus,
    catalog: &crate::catalog::Catalog,
    threat_sources: &Arc<ThreatIndicatorSourceMap>,
    icon_preferences: crate::icons::IconPreferences,
) {
    if let Ok(mut cached) = LAST_FIREWALL_STATUS.lock() {
        *cached = Some(status.clone());
    }
    if let Ok(mut cached) = LAST_THREAT_INDICATOR_SOURCES.lock() {
        *cached = Some(Arc::clone(threat_sources));
    }
    app.set_firewall_enabled(status.enabled);
    app.set_firewall_active(status.active);
    app.set_firewall_backend_text(status.backend.clone().into());
    app.set_firewall_prompt_fail_open(status.prompt_fail_open);
    app.set_firewall_prompt_overflow_count(status.prompt_overflow_count as i32);
    app.set_firewall_forwarding_detected(status.forwarding_detected);
    app.set_firewall_forwarding_enabled(status.forwarding.enabled);
    app.set_firewall_forwarding_policy_index(forwarding_policy_index(status.forwarding.policy));
    app.set_firewall_forwarding_zone_rows(ModelRc::new(VecModel::from(
        status
            .forwarding
            .zones
            .iter()
            .map(|zone| FirewallForwardingZoneRow {
                id: zone.id.clone().into(),
                name: zone.name.clone().into(),
                interfaces: zone.interfaces.join(", ").into(),
                note: zone.note.clone().into(),
                enabled: zone.enabled,
            })
            .collect::<Vec<_>>(),
    )));
    app.set_firewall_forwarding_zone_counter_rows(ModelRc::new(VecModel::from(
        status
            .forwarding
            .zones
            .iter()
            .map(|zone| {
                let counters = if !zone.enabled {
                    "not rendered while the zone is disabled".to_string()
                } else if status.forwarding_traffic.sample_pending {
                    "post-apply kernel counter sample pending".to_string()
                } else if !status.forwarding_traffic.available {
                    "no current kernel counter sample".to_string()
                } else if let Some(counter) = status
                    .forwarding_traffic
                    .zone_counters
                    .iter()
                    .find(|counter| counter.zone_id == zone.id)
                {
                    format!(
                        "in {} · out {}",
                        forwarding_counter_text(counter.ingress_packets, counter.ingress_bytes),
                        forwarding_counter_text(counter.egress_packets, counter.egress_bytes)
                    )
                } else {
                    "not present in the current kernel chain".to_string()
                };
                FirewallForwardingZoneCounterRow {
                    id: zone.id.clone().into(),
                    name: zone.name.clone().into(),
                    interfaces: zone.interfaces.join(", ").into(),
                    counters: counters.into(),
                }
            })
            .collect::<Vec<_>>(),
    )));
    let shadowed = snm_core::shadowed_forwarded_device_rule_ids(
        &status.forwarding.device_rules,
        &status.forwarding.zones,
    )
    .into_iter()
    .collect::<HashSet<_>>();
    app.set_firewall_device_rule_rows(ModelRc::new(VecModel::from(
        status
            .forwarding
            .device_rules
            .iter()
            .map(|rule| forwarded_device_row_for_rule(rule, &shadowed, status))
            .collect::<Vec<_>>(),
    )));
    let mut zone_model = vec![slint::SharedString::from(
        "No zone — use exact interface/any",
    )];
    zone_model.extend(status.forwarding.zones.iter().map(|zone| {
        slint::SharedString::from(format!(
            "Zone: {} ({})",
            zone.name,
            zone.interfaces.join(", ")
        ))
    }));
    app.set_firewall_device_rule_zone_model(ModelRc::new(VecModel::from(zone_model)));
    if app.get_details_context_kind().as_str() == "network-device" {
        app.set_network_device_forwarding_available(status.forwarding.enabled);
        let device_ref = app.get_details_item_key();
        app.set_network_device_rule_rows(ModelRc::new(VecModel::from(
            status
                .forwarding
                .device_rules
                .iter()
                .filter(|rule| rule.device_ref == device_ref.as_str())
                .map(|rule| forwarded_device_row_for_rule(rule, &shadowed, status))
                .collect::<Vec<_>>(),
        )));
    }
    app.set_firewall_device_rule_mac_supported(
        !backend_is_windows(&status.backend) && !backend_is_macos(&status.backend),
    );
    app.set_firewall_device_rule_protocol_supported(!backend_is_windows(&status.backend));
    let reject_supported = !backend_is_windows(&status.backend);
    app.set_firewall_device_rule_reject_supported(reject_supported);
    let action_model = if reject_supported {
        vec![
            slint::SharedString::from("Allow"),
            slint::SharedString::from("Drop"),
            slint::SharedString::from("Reject"),
        ]
    } else {
        vec![
            slint::SharedString::from("Allow"),
            slint::SharedString::from("Drop"),
        ]
    };
    app.set_firewall_device_rule_action_model(ModelRc::new(VecModel::from(action_model)));
    if !reject_supported && app.get_firewall_device_rule_action_index() == 2 {
        app.set_firewall_device_rule_action_index(1);
    }
    app.set_firewall_forwarded_device_rows(ModelRc::new(VecModel::from(
        status
            .forwarding_traffic
            .top_talkers
            .iter()
            .map(|talker| FirewallForwardedDeviceRow {
                address: talker.address.clone().into(),
                family: talker.family.clone().into(),
                traffic: forwarding_counter_text(talker.packets, talker.bytes).into(),
                expiry: if talker.expires_seconds >= 60 {
                    format!("expires in {} min", talker.expires_seconds / 60).into()
                } else {
                    format!("expires in {} s", talker.expires_seconds).into()
                },
            })
            .collect::<Vec<_>>(),
    )));
    app.set_firewall_external_firewall_rows(ModelRc::new(VecModel::from(
        status
            .external_firewall
            .objects
            .iter()
            .map(|object| FirewallExternalFirewallRow {
                implementation: object.implementation.clone().into(),
                kind: object.kind.clone().into(),
                object: object.object.clone().into(),
                detail: object.detail.clone().into(),
            })
            .collect::<Vec<_>>(),
    )));
    app.set_firewall_forwarding_traffic_detail(forwarding_traffic_detail_text(status).into());
    app.set_firewall_lan_dns_status_text(
        format!(
            "{} — {}",
            if status.lan_dns.active {
                "LAN DNS active"
            } else if status.lan_dns.config.enabled {
                "LAN DNS configured but inactive"
            } else {
                "LAN DNS off"
            },
            status.lan_dns.detail
        )
        .into(),
    );
    if !app.get_firewall_lan_dns_dirty() {
        app.set_firewall_lan_dns_enabled(status.lan_dns.config.enabled);
        app.set_firewall_lan_dns_interface(status.lan_dns.config.interface.clone().into());
        app.set_firewall_lan_dns_listen_address(
            status.lan_dns.config.listen_address.clone().into(),
        );
        app.set_firewall_lan_dns_allowed_subnets(
            status.lan_dns.config.allowed_subnets.join(", ").into(),
        );
    }
    app.set_firewall_prompt_timeout_index(match status.prompt_timeout_seconds {
        0..=15 => 0,
        16..=30 => 1,
        31..=60 => 2,
        61..=120 => 3,
        _ => 4,
    });
    app.set_firewall_ruleset_text(rendered_ruleset_text(status).into());
    app.set_firewall_error_text(firewall_diagnostic_text(status).into());
    app.set_firewall_status_text(
        format!(
            "{} · {} rule(s) · {} inbound service(s)",
            if status.active {
                "enforcing"
            } else if status.enabled {
                "enabled but inactive"
            } else {
                "disabled"
            },
            status.rule_count,
            status.inbound_service_count,
        )
        .into(),
    );
    app.set_firewall_input_policy_index(match status.input_policy.as_str() {
        "drop" => 1,
        "reject" => 2,
        _ => 0,
    });
    app.set_firewall_mode_index(match status.mode.as_str() {
        "silent_deny" => 1,
        "ask" => 2,
        _ => 0,
    });
    app.set_firewall_pending_confirmation(status.pending_confirmation);
    app.set_firewall_pending_text(format!("{}s", status.pending_seconds_remaining).into());
    let blocked_rows = status
        .blocked
        .iter()
        .map(|event| {
            let process_path = event
                .process_path
                .as_deref()
                .unwrap_or("unknown executable path");
            let rule_explanation = blocked_decision_explanation(status, event, threat_sources);
            FirewallBlockedRow {
                id: event.id.clone().into(),
                time: short_unix_time(event.time_unix_ms).into(),
                process: event.process_name.clone().into(),
                destination: if event.direction == "inbound" {
                    format!(
                        "{} → {}:{}",
                        if event.source.is_empty() {
                            "unknown peer"
                        } else {
                            event.source.as_str()
                        },
                        event.destination,
                        event.destination_port.unwrap_or(0)
                    )
                } else {
                    format!(
                        "{}:{}",
                        event.destination,
                        event.destination_port.unwrap_or(0)
                    )
                }
                .into(),
                protocol: event.protocol.clone().into(),
                reason: event.reason.clone().into(),
                why: format!(
                    "{}. Direction: {}. Decided by {}. Process/peer: {} (pid {}), path {}. Packet addresses are facts; reverse-DNS or catalog names are display context only.",
                    event.reason,
                    event.direction,
                    rule_explanation,
                    event.process_name,
                    event.pid.map(|pid| pid.to_string()).unwrap_or_else(|| "unknown".into()),
                    process_path
                )
                .into(),
                count: event.count as i32,
                forwarded: event.direction == "forwarded",
            }
        })
        .collect::<Vec<_>>();
    app.set_firewall_blocked_rows(ModelRc::new(VecModel::from(blocked_rows)));
    let filter = app.get_firewall_rule_filter().to_lowercase();
    let mut filtered_rules = status
        .rules
        .iter()
        .filter(|rule| {
            filter.is_empty()
                || [
                    rule.id.as_str(),
                    rule.group.as_str(),
                    rule.note.as_str(),
                    rule.remote_host.as_deref().unwrap_or("any"),
                    rule.program.as_deref().unwrap_or(""),
                    rule.program_script.as_deref().unwrap_or(""),
                    rule.user.as_deref().unwrap_or(""),
                    rule.interface.as_deref().unwrap_or(""),
                ]
                .iter()
                .any(|text| text.to_lowercase().contains(&filter))
        })
        .collect::<Vec<_>>();
    match app.get_firewall_rule_sort_index() {
        1 => filtered_rules.sort_by_key(|rule| format!("{:?}", rule.action)),
        2 => filtered_rules.sort_by_key(|rule| rule.remote_host.clone().unwrap_or_default()),
        3 => filtered_rules.sort_by_key(|rule| rule.group.clone()),
        _ => {}
    }
    let rule_rows = filtered_rules
        .into_iter()
        .map(firewall_rule_row)
        .collect::<Vec<_>>();
    app.set_firewall_rule_rows(ModelRc::new(VecModel::from(rule_rows)));
    let mut counts = std::collections::BTreeMap::<String, (i32, i32)>::new();
    for rule in &status.rules {
        let entry = counts.entry(rule.group.clone()).or_insert((0, 0));
        entry.0 += 1;
        if rule.enabled {
            entry.1 += 1;
        }
    }
    let mut groups = status.rule_groups.clone();
    for name in counts.keys() {
        if !groups.iter().any(|group| &group.name == name) {
            groups.push(snm_core::FirewallRuleGroup {
                name: name.clone(),
                enabled: true,
                built_in: false,
                protected: false,
                note: "metadata missing; recreated on next daemon save".into(),
            });
        }
    }
    groups.sort_by(|a, b| {
        b.built_in
            .cmp(&a.built_in)
            .then_with(|| a.name.cmp(&b.name))
    });
    let group_rows = groups
        .into_iter()
        .map(|group| {
            let (total, enabled_count) = counts.get(&group.name).copied().unwrap_or((0, 0));
            // CAT-08: built-in service groups show which catalog domains they
            // cover. The daemon only knows the seed table; the GUI expands
            // the shared catalog entries at display time.
            let coverage = if group.built_in {
                builtin_group_coverage_text(catalog, &group.name)
            } else {
                String::new()
            };
            FirewallRuleGroupRow {
                name: group.name.into(),
                total,
                enabled_count,
                enabled: group.enabled,
                built_in: group.built_in,
                protected: group.protected,
                note: group.note.into(),
                coverage: coverage.into(),
            }
        })
        .collect::<Vec<_>>();
    app.set_firewall_rule_group_rows(ModelRc::new(VecModel::from(group_rows)));
    let confirm = app.get_firewall_group_delete_confirm().to_string();
    if !confirm.is_empty() && !status.rules.iter().any(|rule| rule.group == confirm) {
        app.set_firewall_group_delete_confirm("".into());
    }
    let rows = status
        .inbound_services
        .iter()
        .map(|service| FirewallServiceRow {
            id: service.id.clone().into(),
            name: service.name.clone().into(),
            detail: firewall_service_detail(service, catalog).into(),
            enabled: service.enabled,
            is_custom: service.id.starts_with("custom-"),
            icon: firewall_service_icon(service, catalog, icon_preferences),
        })
        .collect::<Vec<_>>();
    app.set_firewall_service_rows(ModelRc::new(VecModel::from(rows)));
}

/// Expand a built-in rule group into the catalog domains its service entries
/// cover ("Display name: d1, d2 …"). Seed domains are unioned with the
/// catalog entry's identifiers so the display stays honest even when the
/// catalog knows more destinations than the fixed rules.
fn builtin_group_coverage_text(catalog: &crate::catalog::Catalog, group: &str) -> String {
    let mut parts = Vec::<String>::new();
    for entry_name in snm_core::builtin_group_catalog_entries(std::env::consts::OS, group) {
        let seed_domains: Vec<&'static str> =
            snm_core::builtin_service_rule_seeds(std::env::consts::OS)
                .iter()
                .filter(|seed| seed.group == group && seed.catalog_entry == entry_name)
                .map(|seed| seed.domain)
                .collect();
        let entry = catalog.service_entry(entry_name);
        let label = entry
            .as_ref()
            .map(|entry| entry.display_name.clone())
            .unwrap_or_else(|| entry_name.to_string());
        let mut domains: Vec<String> = seed_domains.iter().map(|d| d.to_string()).collect();
        if let Some(entry) = entry {
            for (domain, suffix) in entry.domains {
                let display = if suffix {
                    format!("*.{domain}")
                } else {
                    domain
                };
                let normalized = display.trim_start_matches("*.");
                if !domains
                    .iter()
                    .any(|d| d.trim_start_matches("*.") == normalized)
                {
                    domains.push(display);
                }
            }
        }
        const SHOWN: usize = 4;
        let shown: Vec<String> = domains.iter().take(SHOWN).cloned().collect();
        let suffix = if domains.len() > SHOWN {
            format!(" +{} more", domains.len() - SHOWN)
        } else {
            String::new()
        };
        if shown.is_empty() {
            parts.push(label);
        } else {
            parts.push(format!("{label}: {}{suffix}", shown.join(", ")));
        }
    }
    parts.join(" · ")
}

pub fn last_threat_indicator_sources() -> Arc<ThreatIndicatorSourceMap> {
    LAST_THREAT_INDICATOR_SOURCES
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
        .unwrap_or_default()
}

pub fn last_firewall_status() -> Option<snm_core::FirewallDaemonStatus> {
    LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
}

pub fn with_last_firewall_status<R>(
    read: impl FnOnce(Option<&snm_core::FirewallDaemonStatus>) -> R,
) -> R {
    let cached = LAST_FIREWALL_STATUS.lock().ok();
    read(cached.as_ref().and_then(|status| status.as_ref()))
}

pub fn last_firewall_review_signature() -> Option<u64> {
    LAST_FIREWALL_STATUS.lock().ok().and_then(|cached| {
        cached
            .as_ref()
            .map(snm_app::assistant::ui_glue::firewall_review_signature)
    })
}

fn split_tls_names(text: &str) -> Vec<String> {
    text.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .trim_end_matches('.')
                .trim_start_matches("*.")
                .to_string()
        })
        .collect()
}

fn split_tls_forwarded_devices(text: &str) -> Vec<String> {
    text.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn tls_lan_binding_candidates() -> Vec<String> {
    let networks = sysinfo::Networks::new()
        .or_else(|_| sysinfo::Networks::new_with_refreshed_list())
        .ok();
    let mut candidates = Vec::new();
    if let Some(networks) = networks {
        for (name, data) in &networks {
            let name = name.to_string_lossy();
            for network in data.ip_networks() {
                if snm_core::tls_lan_proxy_ip_is_private(network.addr) {
                    candidates.push(format!("{name}={}", network.addr));
                }
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

fn tls_lan_binding_candidates_text() -> String {
    let candidates = tls_lan_binding_candidates();
    if candidates.is_empty() {
        "none detected".into()
    } else {
        candidates
            .into_iter()
            .take(16)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn set_tls_lan_binding_choices(app: &AppWindow) {
    let mut choices = vec!["Select private interface/address…".to_string()];
    choices.extend(tls_lan_binding_candidates());
    let model = choices
        .into_iter()
        .map(slint::SharedString::from)
        .collect::<Vec<_>>();
    app.set_tls_lan_binding_model(ModelRc::new(VecModel::from(model)));
}

fn tls_lan_proxy_client_endpoint(endpoint: &str) -> &str {
    endpoint.split_whitespace().last().unwrap_or(endpoint)
}

fn tls_ui_scope_text(config: &snm_core::TlsInspectionConfig) -> String {
    config
        .scope
        .iter()
        .filter(|entry| {
            entry.id.starts_with("ui-domain-")
                && entry.kind == snm_core::TlsInspectionScopeKind::Domain
                && entry.action == snm_core::TlsInspectionAction::Inspect
        })
        .map(|entry| entry.value.clone())
        .collect::<Vec<_>>()
        .join(", ")
}

fn tls_ui_app_scope_text(config: &snm_core::TlsInspectionConfig) -> String {
    config
        .scope
        .iter()
        .filter(|entry| {
            entry.id.starts_with("ui-app-")
                && entry.kind == snm_core::TlsInspectionScopeKind::Application
                && entry.action == snm_core::TlsInspectionAction::Inspect
        })
        .map(|entry| match entry.application_script.as_deref() {
            Some(script) => format!("{} | {script}", entry.value),
            None => entry.value.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn tls_application_scope_id(value: &str, script: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{value}|{}", script.unwrap_or_default()).as_bytes());
    format!(
        "ui-app-{}",
        digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn tls_domain_scope_id(value: &str) -> String {
    let mut id = String::from("ui-domain-");
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            id.push(ch.to_ascii_lowercase());
        } else {
            id.push('-');
        }
    }
    id.chars().take(96).collect()
}

fn tls_config_from_ui(
    app: &AppWindow,
    base: &snm_core::TlsInspectionConfig,
) -> Result<snm_core::TlsInspectionConfig, String> {
    let mut config = base.clone();
    config.enabled = app.get_tls_enabled();
    config.fail_closed = app.get_tls_fail_closed();
    config.transparent_enabled = app.get_tls_transparent_enabled();
    config.quic_mode = if app.get_tls_quic_block() {
        snm_core::TlsQuicMode::Block
    } else {
        snm_core::TlsQuicMode::PassThrough
    };
    let port_text = app.get_tls_proxy_port_text().trim().to_string();
    config.proxy_port = port_text.parse::<u16>().map_err(|_| {
        "TLS proxy port must be a number between 1024 and 65535 (0 is test-only)".to_string()
    })?;
    if config.proxy_port != 0 && config.proxy_port < 1024 {
        return Err("TLS proxy port must be between 1024 and 65535".into());
    }
    let mut domains = split_tls_names(&app.get_tls_scope_text());
    domains.sort();
    domains.dedup();
    config
        .scope
        .retain(|entry| !entry.id.starts_with("ui-domain-") && !entry.id.starts_with("ui-app-"));
    for value in domains {
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: tls_domain_scope_id(&value),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value,
            ports: vec![snm_core::PortRange::single(443)],
            note: "configured in the TLS inspection UI".into(),
            ..Default::default()
        });
    }
    let mut applications = split_tls_names(&app.get_tls_app_scope_text());
    applications.sort();
    applications.dedup();
    let canonical_file = |value: &str, what: &str| -> Result<String, String> {
        let path = std::fs::canonicalize(value).map_err(|e| {
            format!("TLS application scope {value:?} is not an accessible {what} path: {e}")
        })?;
        if !path.is_file() {
            return Err(format!(
                "TLS application scope {:?} is not a file",
                path.display()
            ));
        }
        Ok(path.to_string_lossy().into_owned())
    };
    let mut canonical_applications: Vec<(String, Option<String>)> = Vec::new();
    for value in applications {
        // `executable | script` pins an interpreted script to its canonical
        // interpreter path, matching the firewall program/script model.
        let (executable, script) = match value.split_once('|') {
            Some((executable, script)) => {
                let executable = executable.trim();
                let script = script.trim();
                if executable.is_empty() || script.is_empty() || script.contains('|') {
                    return Err(format!(
                        "TLS application scope {value:?} must be an executable path or `executable | script`"
                    ));
                }
                (
                    canonical_file(executable, "executable")?,
                    Some(canonical_file(script, "script")?),
                )
            }
            None => (canonical_file(&value, "executable")?, None),
        };
        if !canonical_applications.contains(&(executable.clone(), script.clone())) {
            canonical_applications.push((executable, script));
        }
    }
    for (value, script) in canonical_applications {
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: tls_application_scope_id(&value, script.as_deref()),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value,
            application_script: script,
            ports: vec![snm_core::PortRange::single(443)],
            note: "configured in the TLS inspection UI".into(),
            ..Default::default()
        });
    }
    let mut never = split_tls_names(&app.get_tls_never_intercept_text());
    never.sort();
    never.dedup();
    config.extra_never_intercept = never;
    let mut forwarded = Vec::new();
    for value in split_tls_forwarded_devices(&app.get_tls_forwarded_devices_text()) {
        // Entries are `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]`;
        // canonical form keeps stored config stable and deduplicates reliably.
        let normalized = snm_core::parse_tls_forwarded_device_entry(&value)?.canonical();
        if !forwarded.contains(&normalized) {
            forwarded.push(normalized);
        }
    }
    forwarded.sort();
    config.forwarded_devices = forwarded;

    config.lan_proxy.enabled = app.get_tls_lan_proxy_enabled();
    config.lan_proxy.exposure_acknowledged = app.get_tls_lan_proxy_acknowledged();
    config.lan_proxy.block_udp443_fallback = app.get_tls_lan_proxy_block_udp443();
    let lan_port_text = app.get_tls_lan_proxy_port_text().trim().to_string();
    config.lan_proxy.port = lan_port_text.parse::<u16>().map_err(|_| {
        "LAN explicit proxy port must be a number between 1024 and 65535".to_string()
    })?;
    if config.lan_proxy.port < 1024 {
        return Err("LAN explicit proxy port must be between 1024 and 65535".into());
    }
    let mut bindings = Vec::new();
    for value in split_tls_forwarded_devices(&app.get_tls_lan_proxy_bindings_text()) {
        bindings.push(snm_core::parse_tls_lan_proxy_binding_text(&value)?);
    }
    config.lan_proxy.bindings = bindings;
    let mut sources = Vec::new();
    for value in split_tls_forwarded_devices(&app.get_tls_lan_proxy_sources_text()) {
        sources.push(snm_core::canonical_tls_lan_proxy_source(&value)?);
    }
    config.lan_proxy.allowed_sources = sources;
    config.lan_proxy.canonicalize()?;
    config.validate()?;
    Ok(config)
}

fn tls_ca_status_text(present: bool, days_remaining: i64) -> String {
    if !present {
        "no local CA".into()
    } else if days_remaining < 0 {
        "CA expired · rotate it before relying on inspection".into()
    } else if days_remaining <= 30 {
        format!("CA expires in {days_remaining} day(s) · rotate soon")
    } else {
        format!("CA present · expires in {days_remaining} day(s)")
    }
}

pub fn apply_tls_status(app: &AppWindow, status: &snm_core::TlsInspectionStatus) {
    app.set_tls_available(status.implementation_available);
    if let Ok(mut cached) = LAST_TLS_STATUS.lock() {
        *cached = Some(status.clone());
    }
    let config_changed = LAST_TLS_APPLIED_CONFIG
        .lock()
        .ok()
        .is_none_or(|cached| cached.as_ref() != Some(&status.config));
    if config_changed {
        app.set_tls_enabled(status.config.enabled);
        app.set_tls_consent(status.config.enabled);
        app.set_tls_fail_closed(status.config.fail_closed);
        app.set_tls_transparent_enabled(status.config.transparent_enabled);
        app.set_tls_quic_block(status.config.quic_mode == snm_core::TlsQuicMode::Block);
        app.set_tls_proxy_port_text(status.config.proxy_port.to_string().into());
        app.set_tls_scope_text(tls_ui_scope_text(&status.config).into());
        app.set_tls_app_scope_text(tls_ui_app_scope_text(&status.config).into());
        app.set_tls_never_intercept_text(status.config.extra_never_intercept.join(", ").into());
        app.set_tls_forwarded_devices_text(status.config.forwarded_devices.join(", ").into());
        app.set_tls_lan_proxy_enabled(status.config.lan_proxy.enabled);
        app.set_tls_lan_proxy_acknowledged(status.config.lan_proxy.exposure_acknowledged);
        app.set_tls_lan_proxy_port_text(status.config.lan_proxy.port.to_string().into());
        app.set_tls_lan_proxy_bindings_text(
            status
                .config
                .lan_proxy
                .bindings
                .iter()
                .map(|binding| format!("{}={}", binding.interface, binding.address))
                .collect::<Vec<_>>()
                .join(", ")
                .into(),
        );
        app.set_tls_lan_proxy_sources_text(
            status.config.lan_proxy.allowed_sources.join(", ").into(),
        );
        app.set_tls_lan_proxy_block_udp443(status.config.lan_proxy.block_udp443_fallback);
        app.set_tls_lan_proxy_candidates_text(tls_lan_binding_candidates_text().into());
        set_tls_lan_binding_choices(app);
        if let Ok(mut cached) = LAST_TLS_APPLIED_CONFIG.lock() {
            *cached = Some(status.config.clone());
        }
    }
    let state = if !status.implementation_available {
        "TLS inspection unavailable in this daemon build (tls-inspection feature disabled)"
            .to_string()
    } else if status.enabled && status.proxy_running {
        format!(
            "Inspection enabled · proxy {}{}",
            status.proxy_endpoint,
            if status.transparent_active {
                if status.forwarded_active {
                    " · transparent redirect active · forwarded devices active"
                } else {
                    " · transparent redirect active"
                }
            } else {
                ""
            }
        )
    } else if status.enabled {
        "Inspection enabled, but the proxy is not running".to_string()
    } else {
        "TLS inspection disabled".to_string()
    };
    let ca = tls_ca_status_text(status.ca_present, status.ca_days_remaining);
    app.set_tls_status_text(format!("{state} · {ca}").into());
    let stats_text = if status.implementation_available {
        format!(
            "{} inspected · {} passed through · {} blocked · {} never-intercepted · {} active · {} HTTP request(s) · {} HTTP blocked · {} QUIC queued · {} QUIC flows allowed · {} QUIC flows blocked · {} QUIC packets dropped",
            status.inspected_total,
            status.passed_through_total,
            status.blocked_total,
            status.never_intercept_total,
            status.active_inspected_connections,
            status.http_requests_total,
            status.http_blocked_total,
            status.quic_packets_queued,
            status.quic_flows_allowed,
            status.quic_flows_blocked,
            status.quic_packets_dropped,
        )
    } else {
        "No TLS proxy, local CA, or QUIC classifier is compiled into the connected daemon"
            .to_string()
    };
    app.set_tls_stats_text(stats_text.into());
    let recent = status
        .recent_http
        .iter()
        .take(8)
        .map(|entry| {
            format!(
                "{} {} {} {}{} — {}",
                entry.decision,
                entry.method,
                entry.host,
                entry.target,
                if entry.detail == "allowed" {
                    String::new()
                } else {
                    format!(" ({})", entry.detail)
                },
                short_unix_time(entry.time_unix_ms),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    app.set_tls_recent_text(recent.into());
    let udp_fallback = if !status.config.lan_proxy.block_udp443_fallback {
        "UDP/443 fallback blocking off"
    } else if status.lan_proxy_udp443_fallback_active {
        "UDP/443 fallback blocking active for configured sources"
    } else {
        "UDP/443 fallback blocking configured but inactive/unenforced"
    };
    let lan_state = if !status.implementation_available {
        "LAN explicit proxy unavailable in this daemon build".to_string()
    } else if !status.config.lan_proxy.enabled {
        "LAN explicit proxy off".to_string()
    } else if !status.enabled {
        "LAN explicit proxy configured but inactive because TLS inspection is off".to_string()
    } else if status.lan_proxy_status.is_empty() {
        "LAN explicit proxy configured; listener status is starting or unavailable".to_string()
    } else {
        status.lan_proxy_status.clone()
    };
    app.set_tls_lan_proxy_status_text(
        format!(
            "{} · {} · {} unauthorized LAN connection(s) rejected by daemon ACL",
            lan_state, udp_fallback, status.lan_proxy_rejected_total
        )
        .into(),
    );
    let endpoints = if status.lan_proxy_endpoints.is_empty() {
        if status.config.lan_proxy.enabled {
            "No LAN proxy endpoints active; check interface/address binding status".to_string()
        } else {
            "No LAN proxy endpoints active".to_string()
        }
    } else {
        status
            .lan_proxy_endpoints
            .iter()
            .map(|endpoint| {
                format!(
                    "{} — client proxy {}",
                    endpoint,
                    tls_lan_proxy_client_endpoint(endpoint)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    app.set_tls_lan_proxy_endpoints_text(endpoints.into());
    app.set_tls_error_text(status.last_error.clone().into());
}

fn last_tls_config() -> snm_core::TlsInspectionConfig {
    LAST_TLS_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.as_ref().map(|status| status.config.clone()))
        .unwrap_or_default()
}

fn send_tls_config(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    config: snm_core::TlsInspectionConfig,
) {
    std::thread::spawn(move || match firewall_client::set_tls_config(config) {
        Ok(status) => {
            let _ = tx.send(FirewallUiMessage::Notice(
                "TLS inspection configuration updated".into(),
            ));
            let _ = tx.send(FirewallUiMessage::TlsStatus(Ok(Box::new(status))));
        }
        Err(e) => {
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Could not update TLS inspection: {e}"
            )));
            let _ = tx.send(FirewallUiMessage::TlsStatus(firewall_client::tls_status()));
        }
    });
}

pub const ASK_MODE_OFFER_LIMIT: usize = 12;
pub const ASK_MODE_OFFER_WINDOW_SECS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskProgramIdentity {
    pub program: String,
    pub program_sha256: Option<String>,
    pub script: Option<String>,
    pub script_sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AskModeOffer {
    pub key: String,
    pub conn: crate::models::Connection,
    pub last_seen: i64,
    pub identity: Option<AskProgramIdentity>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AskOfferCreationOutcome {
    created: usize,
    skipped_stale_identity: usize,
}

fn ask_offer_key(conn: &crate::models::Connection) -> String {
    format!(
        "{}|{}|{}",
        conn.remote_ip,
        conn.remote_port,
        conn.proto.to_ascii_lowercase()
    )
}

#[cfg(target_os = "linux")]
fn path_sha256(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    std::fs::read(path)
        .ok()
        .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)))
}

#[cfg(target_os = "linux")]
fn interpreter_script_argument(args: &[String]) -> Option<String> {
    if args.len() < 2 {
        return None;
    }
    for arg in args.iter().skip(1) {
        if matches!(arg.as_str(), "-m" | "-c" | "-e" | "--eval") {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.clone());
    }
    None
}

/// Re-validate a historical connection against the *same still-running*
/// process before using it as application identity. A stored path alone is
/// display evidence, and a historic pid can be reused; either mismatch makes
/// the offer destination-only instead of silently weakening application scope.
#[cfg(target_os = "linux")]
pub fn reliable_ask_offer_identity(conn: &crate::models::Connection) -> Option<AskProgramIdentity> {
    if conn.pid == 0 || conn.exe.is_empty() || !conn.exe.starts_with('/') {
        return None;
    }
    let exe = std::fs::read_link(format!("/proc/{}/exe", conn.pid))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let bytes = std::fs::read(format!("/proc/{}/cmdline", conn.pid)).ok()?;
    let args = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    let runtime = std::path::Path::new(&exe)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    let script = (args.len() >= 2
        && matches!(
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
        ))
    .then(|| interpreter_script_argument(&args))
    .flatten()
    .map(|arg| {
        let path = std::path::PathBuf::from(arg);
        let absolute = if path.is_absolute() {
            path
        } else {
            std::fs::read_link(format!("/proc/{}/cwd", conn.pid))
                .unwrap_or_else(|_| std::path::PathBuf::from("/"))
                .join(path)
        };
        std::fs::canonicalize(&absolute)
            .unwrap_or(absolute)
            .to_string_lossy()
            .into_owned()
    });
    let matches_row = conn.exe == exe || script.as_deref() == Some(conn.exe.as_str());
    if !matches_row {
        return None;
    }
    Some(AskProgramIdentity {
        program_sha256: path_sha256(&exe),
        program: exe,
        script_sha256: script.as_deref().and_then(path_sha256),
        script,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn reliable_ask_offer_identity(
    _conn: &crate::models::Connection,
) -> Option<AskProgramIdentity> {
    None
}

fn ask_rule_host_covers(rule_host: Option<&str>, ip: std::net::IpAddr) -> bool {
    let Some(host) = rule_host.map(str::trim).filter(|host| !host.is_empty()) else {
        return true;
    };
    if host.eq_ignore_ascii_case("any") {
        return true;
    }
    if host == ip.to_string() {
        return true;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return ip.is_loopback();
    }
    if host.eq_ignore_ascii_case("lan") {
        return match ip {
            std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    host.parse::<ipnet::IpNet>()
        .is_ok_and(|network| network.contains(&ip))
}

fn enabled_allow_rule_covers_offer(
    rule: &snm_core::FirewallRule,
    offer: &AskModeOffer,
    enabled_groups: &HashSet<String>,
) -> bool {
    if !rule.enabled
        || !enabled_groups.contains(&rule.group)
        || !matches!(rule.action, snm_core::RuleAction::Allow)
        || !matches!(
            rule.direction,
            snm_core::RuleDirection::Outbound | snm_core::RuleDirection::Both
        )
    {
        return false;
    }
    let Ok(ip) = offer.conn.remote_ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    if !ask_rule_host_covers(rule.remote_host.as_deref(), ip) {
        return false;
    }
    let port_covered = rule.remote_ports.is_empty()
        || rule.remote_ports.iter().any(|range| {
            offer.conn.remote_port >= range.start && offer.conn.remote_port <= range.end
        })
        || rule.remote_port == Some(offer.conn.remote_port);
    if !port_covered {
        return false;
    }
    let protocol_covered = rule.protocol.as_deref().is_none_or(|protocol| {
        protocol == "any" || protocol.eq_ignore_ascii_case(&offer.conn.proto)
    });
    if !protocol_covered {
        return false;
    }
    match (rule.program.as_deref(), offer.identity.as_ref()) {
        (None, _) => true,
        (Some(program), Some(identity)) => {
            let program_pin_matches = rule.program_sha256.as_deref().is_none_or(|required| {
                identity
                    .program_sha256
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(required))
            });
            let script_pin_matches = rule
                .program_script_sha256
                .as_deref()
                .is_none_or(|required| {
                    identity
                        .script_sha256
                        .as_deref()
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(required))
                });
            program == identity.program
                && program_pin_matches
                && script_pin_matches
                && match (rule.program_script.as_deref(), identity.script.as_deref()) {
                    (None, None) => true,
                    (None, Some(_)) | (Some(_), None) => false,
                    (Some(required), Some(actual)) => required == actual,
                }
        }
        (Some(_), None) => false,
    }
}

/// Build the bounded, reviewable Ask-mode pre-allow offer set. Rows are not
/// selected by default. Existing enabled Allow rules that already cover the
/// exact tuple are omitted, including broader existing scopes.
pub fn build_ask_mode_offers(
    mut activity: Vec<crate::models::StoredConnectionActivity>,
    rules: &[snm_core::FirewallRule],
    enabled_groups: &HashSet<String>,
    limit: usize,
) -> Vec<AskModeOffer> {
    activity.sort_by_key(|item| item.last_seen);
    activity.reverse();
    let mut seen = HashSet::new();
    let mut offers = Vec::new();
    for item in activity {
        let conn = item.conn;
        if conn.remote_ip.is_empty()
            || conn.remote_port == 0
            || !matches!(conn.proto.to_ascii_lowercase().as_str(), "tcp" | "udp")
            || conn.remote_ip.parse::<std::net::IpAddr>().is_err()
        {
            continue;
        }
        let key = ask_offer_key(&conn);
        if !seen.insert(key.clone()) {
            continue;
        }
        let identity = reliable_ask_offer_identity(&conn);
        let offer = AskModeOffer {
            key,
            conn,
            last_seen: item.last_seen,
            identity,
        };
        if rules
            .iter()
            .any(|rule| enabled_allow_rule_covers_offer(rule, &offer, enabled_groups))
        {
            continue;
        }
        offers.push(offer);
        if offers.len() >= limit {
            break;
        }
    }
    offers
}

fn ask_offer_rows(
    offers: &[AskModeOffer],
    selected: &HashSet<String>,
) -> Vec<snm_app_ui::FirewallAskOfferRow> {
    offers
        .iter()
        .map(|offer| {
            let scope = if offer.identity.is_some() {
                "application + exact destination/port"
            } else {
                "destination-only exact IP/port (no reliable process identity)"
            };
            snm_app_ui::FirewallAskOfferRow {
                key: offer.key.clone().into(),
                app: offer.conn.app.clone().into(),
                endpoint: format!(
                    "{}:{}/{}",
                    offer.conn.remote_ip, offer.conn.remote_port, offer.conn.proto
                )
                .into(),
                scope: scope.into(),
                detail: format!(
                    "last seen {} · narrow permanent Allow in User rules",
                    firewall_last_hit_text((offer.last_seen.max(0) as u64) * 1000)
                )
                .into(),
                selected: selected.contains(&offer.key),
            }
        })
        .collect()
}

fn ask_offer_rule(
    offer: &AskModeOffer,
    existing_ids: &HashSet<String>,
    now_unix_ms: u64,
) -> snm_core::FirewallRule {
    let mut id = format!("ask-offer-{now_unix_ms:x}");
    while existing_ids.contains(&id) {
        id.push('x');
    }
    snm_core::FirewallRule {
        id,
        enabled: true,
        action: snm_core::RuleAction::Allow,
        direction: snm_core::RuleDirection::Outbound,
        program: offer
            .identity
            .as_ref()
            .map(|identity| identity.program.clone()),
        program_sha256: offer
            .identity
            .as_ref()
            .and_then(|identity| identity.program_sha256.clone()),
        program_script: offer
            .identity
            .as_ref()
            .and_then(|identity| identity.script.clone()),
        program_script_sha256: offer
            .identity
            .as_ref()
            .and_then(|identity| identity.script_sha256.clone()),
        remote_host: Some(offer.conn.remote_ip.clone()),
        remote_port: None,
        remote_ports: vec![snm_core::PortRange::single(offer.conn.remote_port)],
        protocol: Some(offer.conn.proto.to_ascii_lowercase()),
        user: None,
        interface: None,
        lifetime: snm_core::RuleLifetime::Permanent,
        priority: snm_core::RulePriority::Normal,
        group: "User rules".into(),
        note: format!(
            "Created by the reviewed Ask-mode offer for {} to {}:{}; {}",
            offer.conn.app,
            offer.conn.remote_ip,
            offer.conn.remote_port,
            if offer.identity.is_some() {
                "application-scoped to revalidated live process identity"
            } else {
                "destination-scoped because reliable process identity was unavailable"
            }
        ),
        created_unix_ms: now_unix_ms,
        hit_count: 0,
        lifetime_hit_baseline: 0,
        last_hit_unix_ms: 0,
    }
}

fn create_selected_ask_offer_rules(
    status: &mut snm_core::FirewallDaemonStatus,
    offers: &[AskModeOffer],
    selected_keys: &HashSet<String>,
) -> AskOfferCreationOutcome {
    let enabled_groups = status
        .rule_groups
        .iter()
        .filter(|group| group.enabled)
        .map(|group| group.name.clone())
        .collect::<HashSet<_>>();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut outcome = AskOfferCreationOutcome::default();
    for offer in offers
        .iter()
        .filter(|offer| selected_keys.contains(&offer.key))
    {
        let mut reviewed_offer = offer.clone();
        if let Some(expected_identity) = offer.identity.as_ref() {
            let current_identity = reliable_ask_offer_identity(&offer.conn);
            if current_identity.as_ref() != Some(expected_identity) {
                outcome.skipped_stale_identity += 1;
                continue;
            }
            reviewed_offer.identity = current_identity;
        } else {
            reviewed_offer.identity = None;
        }
        if status
            .rules
            .iter()
            .any(|rule| enabled_allow_rule_covers_offer(rule, &reviewed_offer, &enabled_groups))
        {
            continue;
        }
        let existing_ids = status
            .rules
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<HashSet<_>>();
        let rule = ask_offer_rule(&reviewed_offer, &existing_ids, now + outcome.created as u64);
        status.rules.push(rule);
        outcome.created += 1;
    }
    outcome
}

fn ask_offer_now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn current_ask_mode_offers(db: &crate::db::Db) -> Vec<AskModeOffer> {
    let Some(status) = LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
    else {
        return Vec::new();
    };
    let enabled_groups = status
        .rule_groups
        .iter()
        .filter(|group| group.enabled)
        .map(|group| group.name.clone())
        .collect::<HashSet<_>>();
    let cutoff = ask_offer_now_unix().saturating_sub(ASK_MODE_OFFER_WINDOW_SECS);
    build_ask_mode_offers(
        db.connection_activity_since(cutoff),
        &status.rules,
        &enabled_groups,
        ASK_MODE_OFFER_LIMIT,
    )
}

pub fn ask_mode_cancelled_status(previous_mode: &str) -> String {
    format!(
        "Ask mode was not enabled; no allow rules were created or sent to the daemon, no safe-apply change was started, and the last reported outbound mode '{previous_mode}' remains unchanged"
    )
}

fn refresh_ask_offer_rows(app: &AppWindow) {
    let offers = ASK_MODE_OFFER_CACHE
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
        .unwrap_or_default();
    let selected = ASK_MODE_OFFER_SELECTED
        .lock()
        .ok()
        .and_then(|selected| selected.clone())
        .unwrap_or_default();
    app.set_firewall_ask_offer_rows(ModelRc::new(VecModel::from(ask_offer_rows(
        &offers, &selected,
    ))));
}

fn open_ask_mode_wizard(app: &AppWindow, db: &crate::db::Db) {
    if LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
        .is_none()
    {
        app.set_firewall_mode_index(cached_firewall_mode_index());
        app.set_status_text(
            "Ask mode was not enabled: daemon status is unavailable, so recent-connection offers cannot be deduplicated safely".into(),
        );
        return;
    }
    let offers = current_ask_mode_offers(db);
    if let Ok(mut cached) = ASK_MODE_OFFER_CACHE.lock() {
        *cached = Some(offers);
    }
    if let Ok(mut selected) = ASK_MODE_OFFER_SELECTED.lock() {
        *selected = Some(HashSet::new());
    }
    app.set_firewall_mode_index(cached_firewall_mode_index());
    refresh_ask_offer_rows(app);
    app.set_firewall_ask_wizard_open(true);
    app.set_status_text(
        "Review optional recent-connection allow offers; nothing is allowed automatically".into(),
    );
}

fn cached_firewall_mode_name() -> String {
    LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.as_ref().map(|status| status.mode.clone()))
        .unwrap_or_else(|| "unknown".into())
}

fn user_rules_group_accepts_ask_offers(status: &snm_core::FirewallDaemonStatus) -> bool {
    status
        .rule_groups
        .iter()
        .find(|group| group.name == "User rules")
        .is_none_or(|group| group.enabled)
}

fn enable_ask_mode_with_reviewed_offers(
    selected_keys: HashSet<String>,
    offers: Vec<AskModeOffer>,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    std::thread::spawn(move || {
        let mut created = 0usize;
        let mut skipped_stale_identity = 0usize;
        if !selected_keys.is_empty() {
            let mut status = match firewall_client::status() {
                Ok(status) => *status,
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Ask mode was not enabled: could not load current firewall rules before creating reviewed offers: {e}. The previous outbound mode remains unchanged."
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    return;
                }
            };
            if !user_rules_group_accepts_ask_offers(&status) {
                let _ = tx.send(FirewallUiMessage::Notice(
                    "Ask mode was not enabled: selected offers target the User rules group, but that group is disabled. Enable the group explicitly or cancel the offers; no rules were created, no mode change was requested, and no safe-apply change was started.".into(),
                ));
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                return;
            }
            let outcome = create_selected_ask_offer_rules(&mut status, &offers, &selected_keys);
            created = outcome.created;
            skipped_stale_identity = outcome.skipped_stale_identity;
            if created != 0 {
                match firewall_client::replace_rules(status.rules) {
                    Ok(updated) => {
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(updated))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Ask mode was not enabled: reviewed allow rules could not be stored atomically: {e}. No offer rule was applied and the previous outbound mode remains unchanged."
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                        return;
                    }
                }
            }
        }
        match firewall_client::set_mode("ask") {
            Ok(status) => {
                let _ = tx.send(FirewallUiMessage::AskModeEnabled);
                let stale_text = if skipped_stale_identity == 0 {
                    String::new()
                } else {
                    format!(
                        "; {skipped_stale_identity} application-scoped offer(s) were skipped because live process identity no longer matched"
                    )
                };
                let offer_text = if created == 0 {
                    format!("no reviewed offer rules were selected or needed{stale_text}")
                } else {
                    format!(
                        "{created} reviewed narrow allow rule(s) were created first{stale_text}"
                    )
                };
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Ask mode enabled; {offer_text}. Nothing was allowed automatically; confirm safe apply if prompted."
                )));
                let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            }
            Err(e) => {
                let rule_text = if created == 0 {
                    "No offer rules were created.".into()
                } else {
                    format!("{created} reviewed allow rule(s) already exist.")
                };
                let current_status = firewall_client::status();
                let state_text = match &current_status {
                    Ok(status) => format!(
                        "The daemon currently reports outbound mode '{}' with {}.",
                        status.mode,
                        if status.pending_confirmation {
                            format!(
                                "a pending safe-apply confirmation ({}s remaining)",
                                status.pending_seconds_remaining
                            )
                        } else {
                            "no pending safe-apply confirmation".into()
                        }
                    ),
                    Err(status_error) => format!(
                        "Current daemon state is unavailable, so the exact mode/safe-apply state cannot be confirmed: {status_error}."
                    ),
                };
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Could not enable Ask mode: {e}. {rule_text} {state_text}"
                )));
                let _ = tx.send(FirewallUiMessage::Status(current_status));
            }
        }
    });
}

pub const ASK_MODE_WIZARD_KEY: &str = "firewall_ask_mode_wizard_seen";

fn firewall_mode_index(mode: &str) -> i32 {
    match mode {
        "silent_deny" => 1,
        "ask" => 2,
        _ => 0,
    }
}

fn cached_firewall_mode_index() -> i32 {
    LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| {
            cached
                .as_ref()
                .map(|status| firewall_mode_index(&status.mode))
        })
        .unwrap_or(0)
}

fn request_firewall_mode_update(
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
    mode: &'static str,
) {
    std::thread::spawn(move || match firewall_client::set_mode(mode) {
        Ok(status) => {
            if mode == "ask" {
                let _ = tx.send(FirewallUiMessage::AskModeEnabled);
            }
            let _ = tx.send(FirewallUiMessage::Notice(
                "Firewall outbound mode updated; confirm safe apply if prompted".into(),
            ));
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
        }
        Err(e) => {
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Could not update firewall outbound mode: {e}"
            )));
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
        }
    });
}

fn enable_inbound_listener_service(
    services: &mut Vec<snm_core::InboundService>,
    protocol: &str,
    port: u16,
) -> String {
    let existing = services.iter_mut().find(|service| {
        !service.id.starts_with("custom-")
            && service
                .ports
                .iter()
                .any(|range| port >= range.start && port <= range.end)
            && (service.protocol == protocol || service.protocol == "tcp_udp")
    });
    if let Some(service) = existing {
        service.enabled = true;
        return service.id.clone();
    }
    let id = format!("custom-listen-{protocol}-{port}");
    if let Some(service) = services.iter_mut().find(|service| service.id == id) {
        service.enabled = true;
    } else {
        services.push(snm_core::InboundService {
            id: id.clone(),
            name: format!("Listening service {port}/{protocol}"),
            enabled: true,
            ports: vec![snm_core::PortRange::single(port)],
            protocol: protocol.to_string(),
            source: snm_core::InboundSource::Lan,
            interface: None,
        });
    }
    id
}

pub fn allow_inbound_listener_key(key: &str, tx: crossbeam_channel::Sender<FirewallUiMessage>) {
    let Some((protocol, port_text)) = key.split_once(':') else {
        return;
    };
    let Ok(port) = port_text.parse::<u16>() else {
        return;
    };
    let protocol = protocol.to_string();
    let Some(cached) = LAST_FIREWALL_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone())
    else {
        return;
    };
    let mut services = cached.inbound_services.clone();
    let service_id = enable_inbound_listener_service(&mut services, &protocol, port);
    std::thread::spawn(
        move || match firewall_client::replace_inbound_services(services) {
            Ok(status) => {
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Allowed inbound {port}/{protocol} from LAN ({service_id})"
                )));
                let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            }
            Err(e) => {
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "Could not allow inbound listener: {e}"
                )));
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            }
        },
    );
}

fn update_forwarded_device_rule_preview(app: &AppWindow, status: &snm_core::FirewallDaemonStatus) {
    match forwarded_device_form_rule(app, status) {
        Ok(rule) => {
            app.set_firewall_error_text("".into());
            app.set_firewall_device_rule_preview(
                forwarded_device_rule_preview(&rule, status).into(),
            );
        }
        Err(error) => {
            app.set_firewall_error_text(error.clone().into());
            app.set_firewall_device_rule_preview(format!("Cannot render preview: {error}").into());
        }
    }
}

pub fn wire(
    app: &AppWindow,
    firewall_tx: crossbeam_channel::Sender<FirewallUiMessage>,
    db: Arc<crate::db::Db>,
    catalog_services: Rc<RefCell<Vec<crate::catalog::CatalogServiceEntry>>>,
) {
    apply_firewall_rule_editor_control_state(
        app,
        &firewall_rule_editor_control_state(current_firewall_rule_editor_platform()),
    );
    set_firewall_interface_choices(app, "");
    let entries = catalog_services.borrow();
    set_firewall_catalog_service_choices(app, entries.as_slice());

    app.on_firewall_catalog_service_selected({
        let weak = app.as_weak();
        let services = Rc::clone(&catalog_services);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let entry = index
                .checked_sub(1)
                .and_then(|entry_index| services.borrow().get(entry_index as usize).cloned());
            let Some(entry) = entry else {
                app.set_firewall_catalog_service_expansion("".into());
                return;
            };
            app.set_firewall_rule_destination(format!("catalog:{}", entry.name).into());
            app.set_firewall_catalog_service_expansion(
                catalog_service_expansion_text(&entry).into(),
            );
        }
    });
    app.on_firewall_refresh({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                let _ = tx.send(FirewallUiMessage::TlsStatus(firewall_client::tls_status()));
            });
        }
    });

    app.on_firewall_disable_all({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if !app.get_firewall_disable_all_confirm() {
                app.set_firewall_disable_all_confirm(true);
                app.set_firewall_error_text(
                    "Click Confirm disable all to turn off firewall enforcement and the local filtering resolver. Policy rules remain stored.".into(),
                );
                return;
            }
            app.set_firewall_disable_all_confirm(false);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match firewall_client::disable_all() {
                    Ok(report) => {
                        let mut message = format!(
                            "All enforcement disabled (DNS objects removed: {}, firewall objects removed: {})",
                            report.dns_removed, report.firewall_removed
                        );
                        if !report.warnings.is_empty() {
                            message.push_str(&format!(" · warnings: {}", report.warnings.join("; ")));
                        }
                        message
                    }
                    Err(e) => format!("Could not disable all enforcement: {e}"),
                };
                let _ = tx.send(FirewallUiMessage::Notice(message));
                let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
            });
        }
    });

    app.on_firewall_enabled_toggled({
        let tx = firewall_tx.clone();
        move |enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::set_enabled(enabled) {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Firewall enforcement {}",
                        if enabled { "enabled" } else { "disabled" }
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not change firewall state: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_firewall_prompt_fail_open_toggled({
        let tx = firewall_tx.clone();
        move |fail_open| {
            let tx = tx.clone();
            std::thread::spawn(
                move || match firewall_client::set_prompt_fail_open(fail_open) {
                    Ok(status) => {
                        let mode = if fail_open {
                            "fail open"
                        } else {
                            "fail closed"
                        };
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Firewall daemon-down behavior set to {mode}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not update daemon-down behavior: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                },
            );
        }
    });

    app.on_firewall_prompt_timeout_selected({
        let tx = firewall_tx.clone();
        move |index| {
            let seconds = match index {
                0 => 15,
                2 => 60,
                3 => 120,
                4 => 300,
                _ => 30,
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                match firewall_client::set_prompt_timeout_seconds(seconds) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Firewall prompt timeout set to {seconds} seconds"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not update firewall prompt timeout: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                }
            });
        }
    });

    app.on_firewall_mode_selected({
        let tx = firewall_tx.clone();
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |index| {
            let mode = match index {
                1 => "silent_deny",
                2 => "ask",
                _ => "silent_allow",
            };
            if mode == "ask" && cached_firewall_mode_name() != "ask" {
                let Some(app) = weak.upgrade() else { return };
                open_ask_mode_wizard(&app, &db);
                return;
            }
            request_firewall_mode_update(tx.clone(), mode);
        }
    });

    app.on_firewall_ask_offer_toggled({
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let key = ASK_MODE_OFFER_CACHE.lock().ok().and_then(|cached| {
                cached
                    .as_ref()
                    .and_then(|offers| offers.get(index as usize).map(|offer| offer.key.clone()))
            });
            let Some(key) = key else { return };
            if let Ok(mut selected) = ASK_MODE_OFFER_SELECTED.lock() {
                let selected = selected.get_or_insert_with(HashSet::new);
                if !selected.insert(key.clone()) {
                    selected.remove(&key);
                }
            }
            refresh_ask_offer_rows(&app);
        }
    });

    app.on_firewall_ask_wizard_cancelled({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            app.set_firewall_ask_wizard_open(false);
            app.set_firewall_mode_index(cached_firewall_mode_index());
            if let Ok(mut selected) = ASK_MODE_OFFER_SELECTED.lock() {
                *selected = Some(HashSet::new());
            }
            app.set_status_text(ask_mode_cancelled_status(&cached_firewall_mode_name()).into());
        }
    });

    app.on_firewall_ask_wizard_confirmed({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_firewall_ask_wizard_open(false);
            }
            let selected = ASK_MODE_OFFER_SELECTED
                .lock()
                .ok()
                .and_then(|selected| selected.clone())
                .unwrap_or_default();
            let offers = ASK_MODE_OFFER_CACHE
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
                .unwrap_or_default();
            enable_ask_mode_with_reviewed_offers(selected, offers, tx.clone());
        }
    });

    app.on_firewall_input_policy_selected({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let policy = match index {
                1 => "drop",
                2 => "reject",
                _ => "allow_all",
            };
            let cached = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone());
            if let Some(status) = &cached
                && firewall_ssh_cutoff_risk(status, policy, &status.inbound_services)
                    && !app.get_firewall_risk_acknowledged()
                {
                    app.set_firewall_error_text(
                        "Active SSH/remote-desktop session detected. Allow its inbound service or tick the remote-access acknowledgement before blocking inbound traffic.".into(),
                    );
                    app.set_status_text("Firewall change blocked to prevent SSH lockout".into());
                    return;
                }
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::set_input_policy(policy) {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Inbound firewall policy updated; confirm safe apply if prompted".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not update inbound firewall policy: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_firewall_service_toggled({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |id, enabled| {
            let Some(app) = weak.upgrade() else { return };
            let cached = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone());
            let tx = tx.clone();
            let Some(cached) = cached else {
                app.set_status_text(
                    "Firewall services are unavailable because the daemon is not connected".into(),
                );
                return;
            };
            let mut services = cached.inbound_services.clone();
            let service_name = {
                let Some(service) = services
                    .iter_mut()
                    .find(|service| service.id == id.as_str())
                else {
                    app.set_status_text(format!("Unknown firewall service {id}").into());
                    return;
                };
                service.enabled = enabled;
                service.name.clone()
            };
            if firewall_ssh_cutoff_risk(&cached, &cached.input_policy, &services)
                && !app.get_firewall_risk_acknowledged()
            {
                app.set_firewall_error_text(
                    "Active SSH/remote-desktop session detected. Keep its inbound service enabled or tick the remote-access acknowledgement before disabling it.".into(),
                );
                app.set_status_text("Firewall change blocked to prevent SSH lockout".into());
                return;
            }
            std::thread::spawn(move || {
                match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Inbound service {} {}",
                            service_name,
                            if enabled { "enabled" } else { "disabled" }
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not update inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                }
            });
        }
    });

    app.on_firewall_revert_apply({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::rollback_apply() {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Firewall safe-apply change reverted".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not revert firewall change: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_firewall_add_custom_service({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let source_index = app.get_firewall_custom_source_index();
            if anyone_exposure_needs_confirmation(
                source_index,
                app.get_firewall_custom_anyone_confirmed(),
            ) {
                app.set_firewall_error_text(
                    "Opening a service to anyone requires the explicit anyone-exposure confirmation.".into(),
                );
                return;
            }
            let service = match custom_firewall_service(
                &app.get_firewall_custom_name(),
                &app.get_firewall_custom_ports(),
                app.get_firewall_custom_protocol_index(),
                source_index,
                &app.get_firewall_custom_cidr(),
                &app.get_firewall_custom_interface(),
            ) {
                Ok(service) => service,
                Err(e) => {
                    app.set_firewall_error_text(e.into());
                    return;
                }
            };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let mut services = cached.inbound_services.clone();
            if services.iter().any(|existing| {
                existing.id == service.id
                    || existing.name.eq_ignore_ascii_case(&service.name)
            }) {
                app.set_firewall_error_text("A service with this name already exists".into());
                return;
            }
            services.push(service);
            let tx = tx.clone();
            std::thread::spawn(move || {
                match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(
                            "Custom inbound service added".into(),
                        ));
                        let _ = tx.send(FirewallUiMessage::CustomServiceAdded);
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not add custom inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                }
            });
        }
    });

    app.on_firewall_remove_service({
        let tx = firewall_tx.clone();
        move |id| {
            if !id.starts_with("custom-") {
                return;
            }
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let services = cached
                .inbound_services
                .into_iter()
                .filter(|service| service.id != id.as_str())
                .collect::<Vec<_>>();
            let tx = tx.clone();
            std::thread::spawn(
                move || match firewall_client::replace_inbound_services(services) {
                    Ok(status) => {
                        let _ = tx.send(FirewallUiMessage::Notice(
                            "Custom inbound service removed".into(),
                        ));
                        let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                    }
                    Err(e) => {
                        let _ = tx.send(FirewallUiMessage::Notice(format!(
                            "Could not remove custom inbound service: {e}"
                        )));
                        let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                    }
                },
            );
        }
    });

    app.on_firewall_listen_allow({
        let tx = firewall_tx.clone();
        move |key| allow_inbound_listener_key(key.as_str(), tx.clone())
    });

    app.on_firewall_preview_device_rule({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            update_forwarded_device_rule_preview(&app, &status);
        }
    });

    app.on_firewall_save_device_rule({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let rule = match forwarded_device_form_rule(&app, &status) {
                Ok(rule) => rule,
                Err(error) => {
                    app.set_firewall_error_text(error.into());
                    return;
                }
            };
            if let Some(error) = forwarded_device_rule_platform_error(&rule, &status.backend) {
                app.set_firewall_error_text(error.into());
                app.set_firewall_device_rule_preview(
                    forwarded_device_rule_preview(&rule, &status).into(),
                );
                return;
            }
            app.set_firewall_device_rule_preview(
                forwarded_device_rule_preview(&rule, &status).into(),
            );
            let mut rules = status.forwarding.device_rules.clone();
            if let Some(existing) = rules.iter_mut().find(|existing| existing.id == rule.id) {
                *existing = rule;
            } else if rules.len() >= snm_core::MAX_FORWARDED_DEVICE_RULES {
                app.set_firewall_error_text(
                    format!(
                        "at most {} forwarded-device rules are supported",
                        snm_core::MAX_FORWARDED_DEVICE_RULES
                    )
                    .into(),
                );
                return;
            } else {
                rules.push(rule);
            }
            let mut config = status.forwarding.clone();
            config.device_rules = rules.clone();
            if let Err(error) = config.validate() {
                app.set_firewall_error_text(error.into());
                return;
            }
            send_forwarded_device_rules_async(
                tx.clone(),
                rules,
                "Forwarded-device rule saved; confirm safe apply if prompted".into(),
                true,
            );
        }
    });

    app.on_firewall_clear_device_rule_form({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                clear_forwarded_device_rule_form(&app);
            }
        }
    });

    app.on_firewall_edit_device_rule({
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let Some(rule) = status
                .forwarding
                .device_rules
                .iter()
                .find(|rule| rule.id == id.as_str())
            else {
                return;
            };
            app.set_firewall_device_rule_edit_id(rule.id.clone().into());
            app.set_firewall_device_rule_device_ref(rule.device_ref.clone().into());
            app.set_firewall_device_rule_label(rule.label.clone().into());
            app.set_firewall_device_rule_mac(rule.device_mac.clone().unwrap_or_default().into());
            app.set_firewall_device_rule_ips(rule.device_ips.join(", ").into());
            app.set_firewall_device_rule_identity(forwarded_device_rule_identity_text(rule).into());
            app.set_firewall_device_rule_match_index(if rule.is_mac_matched() { 1 } else { 0 });
            app.set_firewall_device_rule_direction_index(match rule.direction {
                snm_core::ForwardedDeviceRuleDirection::From => 0,
                snm_core::ForwardedDeviceRuleDirection::To => 1,
                snm_core::ForwardedDeviceRuleDirection::Both => 2,
            });
            app.set_firewall_device_rule_action_index(match rule.action {
                snm_core::ForwardedDeviceRuleAction::Allow => 0,
                snm_core::ForwardedDeviceRuleAction::Drop => 1,
                snm_core::ForwardedDeviceRuleAction::Reject => 2,
            });
            app.set_firewall_device_rule_scope(rule.destination.clone().unwrap_or_default().into());
            app.set_firewall_device_rule_protocol_index(match rule.protocol.as_deref() {
                Some("tcp") => 1,
                Some("udp") => 2,
                Some("icmp") => 3,
                _ => 0,
            });
            app.set_firewall_device_rule_ports(
                rule.remote_ports
                    .iter()
                    .map(|range| {
                        if range.start == range.end {
                            range.start.to_string()
                        } else {
                            format!("{}-{}", range.start, range.end)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into(),
            );
            app.set_firewall_device_rule_interface(
                rule.interface.clone().unwrap_or_default().into(),
            );
            let zone_index = rule
                .zone_id
                .as_deref()
                .and_then(|zone_id| {
                    status
                        .forwarding
                        .zones
                        .iter()
                        .position(|zone| zone.id == zone_id)
                })
                .map(|index| index as i32 + 1)
                .unwrap_or(0);
            app.set_firewall_device_rule_zone(rule.zone_id.clone().unwrap_or_default().into());
            app.set_firewall_device_rule_zone_index(zone_index);
            app.set_firewall_device_rule_group(rule.group.clone().into());
            app.set_firewall_device_rule_expiry_index(match rule.expiry {
                snm_core::ForwardedDeviceRuleExpiry::Never => 0,
                snm_core::ForwardedDeviceRuleExpiry::UntilReboot => 4,
                snm_core::ForwardedDeviceRuleExpiry::At { unix_ms } => {
                    let remaining = unix_ms.saturating_sub(app_now_unix_ms()) / 60_000;
                    if remaining <= 20 {
                        1
                    } else if remaining <= 90 {
                        2
                    } else {
                        3
                    }
                }
            });
            app.set_firewall_device_rule_note(rule.note.clone().into());
            app.set_firewall_device_rule_enabled(rule.enabled);
            app.set_firewall_device_rule_preview(
                forwarded_device_rule_preview(rule, &status).into(),
            );
        }
    });

    app.on_firewall_device_rule_toggled({
        let tx = firewall_tx.clone();
        move |id, enabled| {
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut rules = status.forwarding.device_rules.clone();
            let Some(rule) = rules.iter_mut().find(|rule| rule.id == id.as_str()) else {
                return;
            };
            if rule.enabled == enabled {
                return;
            }
            rule.enabled = enabled;
            send_forwarded_device_rules_async(
                tx.clone(),
                rules,
                format!(
                    "Forwarded-device rule {}; confirm safe apply if prompted",
                    if enabled { "enabled" } else { "disabled" }
                ),
                false,
            );
        }
    });

    app.on_firewall_remove_device_rule({
        let tx = firewall_tx.clone();
        move |id| {
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut rules = status.forwarding.device_rules.clone();
            let old_len = rules.len();
            rules.retain(|rule| rule.id != id.as_str());
            if rules.len() == old_len {
                return;
            }
            send_forwarded_device_rules_async(
                tx.clone(),
                rules,
                "Forwarded-device rule deleted; confirm safe apply if prompted".into(),
                false,
            );
        }
    });

    app.on_firewall_move_device_rule({
        let tx = firewall_tx.clone();
        move |id, delta| {
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut rules = status.forwarding.device_rules.clone();
            let Some(index) = rules.iter().position(|rule| rule.id == id.as_str()) else {
                return;
            };
            let new_index = if delta < 0 {
                index.saturating_sub(delta.unsigned_abs() as usize)
            } else {
                (index + delta as usize).min(rules.len().saturating_sub(1))
            };
            if new_index == index {
                return;
            }
            let rule = rules.remove(index);
            rules.insert(new_index, rule);
            send_forwarded_device_rules_async(
                tx.clone(),
                rules,
                "Forwarded-device rule order updated; confirm safe apply if prompted".into(),
                false,
            );
        }
    });

    app.on_firewall_quarantine_device_rule({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_firewall_device_rule_device_ref().trim().is_empty() {
                app.set_firewall_error_text("choose a device before preparing quarantine".into());
                return;
            }
            app.set_firewall_device_rule_action_index(1);
            app.set_firewall_device_rule_direction_index(2);
            app.set_firewall_device_rule_scope("".into());
            app.set_firewall_device_rule_protocol_index(0);
            app.set_firewall_device_rule_ports("".into());
            app.set_firewall_device_rule_group("Devices".into());
            app.set_firewall_device_rule_expiry_index(2);
            app.set_firewall_device_rule_enabled(true);
            if app.get_firewall_device_rule_note().trim().is_empty() {
                app.set_firewall_device_rule_note(
                    "Temporary quarantine prepared from the device-rule editor".into(),
                );
            }
            app.set_status_text(
                "Quarantine rule prepared: review the exact preview, then press Save rule; it is not active yet".into(),
            );
            if let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            {
                update_forwarded_device_rule_preview(&app, &status);
            }
        }
    });

    app.on_firewall_create_device_rule_from_address({
        let weak = app.as_weak();
        move |address| {
            let Some(app) = weak.upgrade() else { return };
            let address = address.trim().to_string();
            if address.parse::<std::net::IpAddr>().is_err() {
                app.set_firewall_error_text("invalid forwarded-device address".into());
                return;
            }
            prepare_forwarded_device_rule_form(
                &app,
                &format!("forwarded-ip:{address}"),
                &format!("Forwarded device {address}"),
                "",
                std::slice::from_ref(&address),
                "",
                false,
            );
            app.set_firewall_device_rule_expiry_index(0);
            app.set_status_text(
                "Device-rule editor prefilled from a recent forwarded source; review Preview before saving".into(),
            );
        }
    });

    app.on_firewall_make_device_rule_from_blocked({
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            let Some(status) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let Some(event) = status
                .blocked
                .iter()
                .find(|event| event.id == id.as_str() && event.direction == "forwarded")
            else {
                app.set_firewall_error_text("blocked forwarded flow is no longer available".into());
                return;
            };
            let Some(address) = forwarded_flow_device_address(event) else {
                app.set_firewall_error_text("blocked forwarded flow has no numeric device address".into());
                return;
            };
            app.set_firewall_section(6);
            prepare_forwarded_device_rule_form(
                &app,
                &format!("forwarded-ip:{address}"),
                &format!("Forwarded device {address}"),
                "",
                std::slice::from_ref(&address),
                "",
                false,
            );
            let remote_endpoint = if address == event.destination {
                event.source.clone()
            } else {
                event.destination.clone()
            };
            app.set_firewall_device_rule_scope(remote_endpoint.into());
            app.set_firewall_device_rule_protocol_index(match event.protocol.as_str() {
                "tcp" => 1,
                "udp" => 2,
                "icmp" | "icmp6" | "ipv6-icmp" => 3,
                _ => 0,
            });
            app.set_firewall_device_rule_direction_index(if address == event.destination {
                1
            } else {
                0
            });
            app.set_firewall_device_rule_ports(
                (if address == event.destination {
                    event.source_port
                } else {
                    event.destination_port
                })
                .map(|port| port.to_string())
                .unwrap_or_default()
                .into(),
            );
            app.set_firewall_device_rule_note(
                format!("Prepared from blocked forwarded flow {} at {}", event.id, short_unix_time(event.time_unix_ms)).into(),
            );
            update_forwarded_device_rule_preview(&app, &status);
            app.set_status_text(
                "Device-rule editor prefilled from the blocked forwarded flow; review the exact preview before saving".into(),
            );
        }
    });

    app.on_firewall_forwarding_enabled_toggled({
        let tx = firewall_tx.clone();
        move |enabled| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut config = cached.forwarding.clone();
            if config.enabled == enabled {
                return;
            }
            config.enabled = enabled;
            send_forwarding_config_async(
                tx.clone(),
                config,
                format!(
                    "Forwarding filter {}; confirm safe apply if prompted",
                    if enabled { "enabled" } else { "disabled" }
                ),
                false,
            );
        }
    });

    app.on_firewall_forwarding_policy_selected({
        let tx = firewall_tx.clone();
        move |index| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut config = cached.forwarding.clone();
            let policy = forwarding_policy_from_index(index);
            if config.policy == policy {
                return;
            }
            config.policy = policy;
            send_forwarding_config_async(
                tx.clone(),
                config,
                "Forwarding default policy updated; confirm safe apply if prompted".into(),
                false,
            );
        }
    });

    app.on_firewall_clear_forwarding_zone_form({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            app.set_firewall_forwarding_zone_edit_id("".into());
            app.set_firewall_forwarding_zone_name("".into());
            app.set_firewall_forwarding_zone_interfaces("".into());
            app.set_firewall_forwarding_zone_note("".into());
            app.set_firewall_forwarding_zone_enabled(true);
        }
    });

    app.on_firewall_save_forwarding_zone({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let name = app.get_firewall_forwarding_zone_name().trim().to_string();
            let interfaces =
                parse_forwarding_interfaces(&app.get_firewall_forwarding_zone_interfaces());
            if interfaces.is_empty() && app.get_firewall_forwarding_zone_enabled() {
                app.set_firewall_error_text(
                    "an enabled forwarding zone needs at least one interface".into(),
                );
                return;
            }
            let edit_id = app.get_firewall_forwarding_zone_edit_id().to_string();
            let existing = cached
                .forwarding
                .zones
                .iter()
                .find(|zone| zone.id == edit_id);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_millis() as u64)
                .unwrap_or(0);
            let mut id = if edit_id.is_empty() {
                format!("zone-{now:x}")
            } else {
                edit_id.clone()
            };
            while cached
                .forwarding
                .zones
                .iter()
                .any(|zone| zone.id == id && zone.id != edit_id)
            {
                id.push('x');
            }
            let zone = snm_core::ForwardingZone {
                id,
                name,
                enabled: app.get_firewall_forwarding_zone_enabled(),
                interfaces,
                note: app.get_firewall_forwarding_zone_note().trim().to_string(),
            };
            if let Err(e) = zone.validate() {
                app.set_firewall_error_text(e.into());
                return;
            }
            let mut config = cached.forwarding.clone();
            if let Some(index) = config
                .zones
                .iter()
                .position(|existing_zone| existing_zone.id == edit_id)
            {
                config.zones[index] = zone;
            } else if existing.is_none() && !edit_id.is_empty() {
                app.set_firewall_error_text("the edited forwarding zone no longer exists".into());
                return;
            } else {
                config.zones.push(zone);
            }
            if let Err(e) = config.validate() {
                app.set_firewall_error_text(e.into());
                return;
            }
            send_forwarding_config_async(
                tx.clone(),
                config,
                "Forwarding zone saved; confirm safe apply if prompted".into(),
                true,
            );
        }
    });

    app.on_firewall_edit_forwarding_zone({
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let Some(zone) = cached
                .forwarding
                .zones
                .iter()
                .find(|zone| zone.id == id.as_str())
            else {
                return;
            };
            app.set_firewall_forwarding_zone_edit_id(zone.id.clone().into());
            app.set_firewall_forwarding_zone_name(zone.name.clone().into());
            app.set_firewall_forwarding_zone_interfaces(zone.interfaces.join(", ").into());
            app.set_firewall_forwarding_zone_note(zone.note.clone().into());
            app.set_firewall_forwarding_zone_enabled(zone.enabled);
        }
    });

    app.on_firewall_forwarding_zone_toggled({
        let tx = firewall_tx.clone();
        move |id, enabled| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut config = cached.forwarding.clone();
            let Some(zone) = config.zones.iter_mut().find(|zone| zone.id == id.as_str()) else {
                return;
            };
            if zone.enabled == enabled {
                return;
            }
            zone.enabled = enabled;
            send_forwarding_config_async(
                tx.clone(),
                config,
                "Forwarding zone state updated; confirm safe apply if prompted".into(),
                false,
            );
        }
    });

    app.on_firewall_remove_forwarding_zone({
        let tx = firewall_tx.clone();
        move |id| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut config = cached.forwarding.clone();
            let old_len = config.zones.len();
            config.zones.retain(|zone| zone.id != id.as_str());
            if config.zones.len() == old_len {
                return;
            }
            send_forwarding_config_async(
                tx.clone(),
                config,
                "Forwarding zone removed; confirm safe apply if prompted".into(),
                true,
            );
        }
    });

    app.on_firewall_lan_dns_apply({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let config = snm_core::LanDnsConfig {
                enabled: app.get_firewall_lan_dns_enabled(),
                interface: app.get_firewall_lan_dns_interface().trim().to_string(),
                listen_address: app.get_firewall_lan_dns_listen_address().trim().to_string(),
                allowed_subnets: parse_lan_dns_subnets(&app.get_firewall_lan_dns_allowed_subnets()),
            };
            if let Err(e) = config.validate() {
                app.set_firewall_error_text(e.into());
                return;
            }
            send_lan_dns_config_async(tx.clone(), config);
        }
    });

    app.on_firewall_clear_rule_form({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                clear_firewall_rule_form(&app);
            }
        }
    });

    app.on_firewall_edit_rule({
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let Some(rule) = cached.rules.iter().find(|rule| rule.id == id.as_str()) else {
                return;
            };
            app.set_firewall_rule_edit_id(rule.id.clone().into());
            app.set_firewall_rule_action_index(match rule.action {
                snm_core::RuleAction::Allow => 0,
                snm_core::RuleAction::Reject => 2,
                snm_core::RuleAction::Prompt => 3,
                _ => 1,
            });
            app.set_firewall_rule_direction_index(match rule.direction {
                snm_core::RuleDirection::Inbound => 1,
                snm_core::RuleDirection::Both => 2,
                _ => 0,
            });
            app.set_firewall_rule_protocol_index(match rule.protocol.as_deref() {
                Some("tcp") => 1,
                Some("udp") => 2,
                Some("icmp") | Some("icmpv6") | Some("icmp6") => 3,
                _ => 0,
            });
            app.set_firewall_rule_destination(rule.remote_host.clone().unwrap_or_default().into());
            app.set_firewall_rule_ports(editable_firewall_ports_text(rule).into());
            app.set_firewall_rule_program(rule.program.clone().unwrap_or_default().into());
            app.set_firewall_rule_program_pinned(rule.program_sha256.is_some());
            if let Some(user) = rule.user.as_deref() {
                let current = firewall_current_account_name().unwrap_or_default();
                if user == firewall_system_account_name() {
                    app.set_firewall_rule_user_index(2);
                    app.set_firewall_rule_user_text("".into());
                } else if !current.is_empty() && user == current {
                    app.set_firewall_rule_user_index(1);
                    app.set_firewall_rule_user_text("".into());
                } else {
                    app.set_firewall_rule_user_index(3);
                    app.set_firewall_rule_user_text(user.into());
                }
            } else {
                app.set_firewall_rule_user_index(0);
                app.set_firewall_rule_user_text("".into());
            }
            let interface = rule.interface.clone().unwrap_or_default();
            app.set_firewall_rule_interface(interface.clone().into());
            set_firewall_interface_choices(&app, &interface);
            app.set_firewall_rule_group(rule.group.clone().into());
            app.set_firewall_rule_note(rule.note.clone().into());
            app.set_firewall_rule_priority_high(rule.priority == snm_core::RulePriority::High);
            app.set_firewall_rule_lifetime_index(match rule.lifetime {
                snm_core::RuleLifetime::Timed { seconds } if seconds <= 5 * 60 => 1,
                snm_core::RuleLifetime::Timed { .. } => 2,
                snm_core::RuleLifetime::UntilReboot => 3,
                snm_core::RuleLifetime::Once => 4,
                snm_core::RuleLifetime::UntilAppExits => 5,
                _ => 0,
            });
        }
    });

    app.on_firewall_duplicate_rule({
        let tx = firewall_tx.clone();
        move |id| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let Some(original) = cached
                .rules
                .iter()
                .find(|rule| rule.id == id.as_str())
                .cloned()
            else {
                return;
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_millis() as u64)
                .unwrap_or_default();
            let mut duplicate = original;
            duplicate.id = format!("{}-copy-{now:x}", duplicate.id);
            if duplicate.id.len() > 96 {
                duplicate.id = format!("copy-{now:x}");
            }
            duplicate.enabled = false;
            duplicate.hit_count = 0;
            duplicate.last_hit_unix_ms = 0;
            duplicate.created_unix_ms = now;
            duplicate.note = if duplicate.note.is_empty() {
                "Duplicated rule; disabled by default".into()
            } else {
                format!("{} (copy)", duplicate.note)
            };
            let mut rules = cached.rules.clone();
            rules.push(duplicate);
            replace_firewall_rules_async(
                tx.clone(),
                rules,
                "Firewall rule duplicated disabled; edit and enable it when ready".into(),
            );
        }
    });

    app.on_firewall_browse_rule_program({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if let Some(path) = crate::app_file_dialog()
                .set_title("Choose application executable")
                .pick_file()
            {
                let path = std::fs::canonicalize(&path).unwrap_or(path);
                app.set_firewall_rule_program(path.to_string_lossy().into_owned().into());
            }
        }
    });

    app.on_firewall_save_rule({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        let catalog_services = Rc::clone(&catalog_services);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let edit_id = app.get_firewall_rule_edit_id().to_string();
            let existing_index = (!edit_id.is_empty())
                .then(|| cached.rules.iter().position(|rule| rule.id == edit_id))
                .flatten();
            let existing = existing_index.map(|index| cached.rules[index].clone());
            let existing_ids = cached
                .rules
                .iter()
                .map(|rule| rule.id.clone())
                .collect::<HashSet<_>>();
            let destination = app.get_firewall_rule_destination();
            let catalog_entry = destination.strip_prefix("catalog:").and_then(|name| {
                catalog_services
                    .borrow()
                    .iter()
                    .find(|entry| entry.name == name)
                    .cloned()
            });
            let mut expansion_rules = Vec::new();
            let rule = if let Some(ref entry) = catalog_entry {
                if entry.domains.len() > 128 {
                    app.set_firewall_error_text(format!(
                        "{} has {} catalog domains; refusing to create more than 128 rules in one operation",
                        entry.display_name,
                        entry.domains.len()
                    ).into());
                    return;
                }
                let mut template = match firewall_rule_from_form_with_destination(
                    &app,
                    existing.as_ref(),
                    &existing_ids,
                    "",
                ) {
                    Ok(rule) => rule,
                    Err(e) => {
                        app.set_firewall_error_text(e.into());
                        return;
                    }
                };
                if !template.note.is_empty() {
                    template.note.push_str(" · ");
                }
                template.note.push_str(&format!("Catalog service: {}", entry.display_name));
                template.note = template.note.chars().take(240).collect();
                let mut allocated_ids = existing_ids.clone();
                if let Some(existing_rule) = existing.as_ref() {
                    allocated_ids.remove(&existing_rule.id);
                }
                for (index, (domain, suffix)) in entry.domains.iter().enumerate() {
                    let host = if *suffix {
                        format!("*.{domain}")
                    } else {
                        domain.clone()
                    };
                    let Some(host) = (match firewall_rule_destination(&host) {
                        Ok(host) => host,
                        Err(e) => {
                            app.set_firewall_error_text(format!(
                                "catalog domain {domain:?} for {} is invalid: {e}",
                                entry.display_name
                            ).into());
                            return;
                        }
                    }) else {
                        continue;
                    };
                    let mut rule = template.clone();
                    rule.remote_host = Some(host);
                    if index > 0 {
                        rule.id = format!("{}-cat{index}", template.id);
                        while allocated_ids.contains(&rule.id) {
                            rule.id.push('x');
                        }
                        rule.created_unix_ms = template.created_unix_ms;
                        rule.hit_count = 0;
                        rule.last_hit_unix_ms = 0;
                    }
                    allocated_ids.insert(rule.id.clone());
                    expansion_rules.push(rule);
                }
                if expansion_rules.is_empty() {
                    app.set_firewall_error_text(format!(
                        "Catalog service {} has no usable domain identifiers",
                        entry.display_name
                    ).into());
                    return;
                }
                expansion_rules[0].clone()
            } else {
                match firewall_rule_from_form(&app, existing.as_ref(), &existing_ids) {
                    Ok(rule) => rule,
                    Err(e) => {
                        app.set_firewall_error_text(e.into());
                        return;
                    }
                }
            };
            let broad_inbound_block = catalog_entry.is_none()
                && matches!(rule.action, snm_core::RuleAction::Block | snm_core::RuleAction::Reject)
                && matches!(rule.direction, snm_core::RuleDirection::Inbound | snm_core::RuleDirection::Both)
                && rule.remote_host.is_none();
            if broad_inbound_block
                && cached.enabled
                && !app.get_firewall_risk_acknowledged()
                && remote_session_ports_detected().into_iter().any(|port| {
                    !cached
                        .inbound_services
                        .iter()
                        .any(|service| inbound_service_covers_port(service, port))
                })
            {
                app.set_firewall_error_text(
                    "Active SSH/remote-desktop session detected. Allow its inbound service or tick the remote-access acknowledgement before adding a broad inbound block.".into(),
                );
                return;
            }
            let mut rules = cached.rules.clone();
            let success = if catalog_entry.is_some() {
                let count = expansion_rules.len();
                if let Some(index) = existing_index {
                    rules.splice(index..=index, expansion_rules);
                    format!("Catalog service rule expanded into {count} domain rules")
                } else {
                    rules.extend(expansion_rules);
                    format!("Catalog service expanded into {count} domain rules")
                }
            } else if let Some(index) = existing_index {
                rules[index] = rule;
                "Firewall rule updated".to_string()
            } else {
                rules.push(rule);
                "Firewall rule added".to_string()
            };
            replace_firewall_rules_async(tx.clone(), rules, success);
        }
    });

    app.on_firewall_allow_blocked({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                app.set_firewall_error_text("Firewall daemon is not connected".into());
                return;
            };
            let Some(event) = cached
                .blocked
                .iter()
                .find(|event| event.id == id.as_str())
                .cloned()
            else {
                app.set_firewall_error_text("Blocked connection is no longer in recent history".into());
                return;
            };
            if event.destination.parse::<std::net::IpAddr>().is_err() {
                app.set_firewall_error_text(
                    "This blocked destination is not an enforceable IP address".into(),
                );
                return;
            }
            let ports = event
                .destination_port
                .map(snm_core::PortRange::single)
                .into_iter()
                .collect::<Vec<_>>();
            let protocol = matches!(event.protocol.as_str(), "tcp" | "udp")
                .then(|| event.protocol.clone());
            let exact_conflict = cached.rules.iter().any(|rule| {
                rule.remote_host.as_deref() == Some(event.destination.as_str())
                    && rule.remote_ports == ports
                    && rule.protocol == protocol
                    && matches!(
                        rule.direction,
                        snm_core::RuleDirection::Outbound | snm_core::RuleDirection::Both
                    )
            });
            if exact_conflict {
                app.set_firewall_error_text(
                    "An exact outbound rule already exists for this destination/port. Edit or remove it in Rules instead of adding a conflicting exception.".into(),
                );
                return;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_millis() as u64)
                .unwrap_or(0);
            let mut rule_id = format!("allow-blocked-{now:x}");
            while cached.rules.iter().any(|rule| rule.id == rule_id) {
                rule_id.push('x');
            }
            let mut rules = cached.rules.clone();
            rules.push(snm_core::FirewallRule {
                id: rule_id,
                enabled: true,
                action: snm_core::RuleAction::Allow,
                direction: snm_core::RuleDirection::Outbound,
                program: None,
                program_sha256: None,
                program_script: None,
                program_script_sha256: None,
                remote_host: Some(event.destination.clone()),
                remote_port: None,
                remote_ports: ports,
                protocol,
                user: None,
                interface: None,
                lifetime: snm_core::RuleLifetime::Permanent,
                priority: snm_core::RulePriority::High,
                group: "User rules".into(),
                note: format!(
                    "Allow after blocked prompt; observed process {} ({})",
                    event.process_name,
                    event.process_path.as_deref().unwrap_or("unknown path")
                ),
                created_unix_ms: now,
                hit_count: 0,
                lifetime_hit_baseline: 0,
                last_hit_unix_ms: 0,
            });
            replace_firewall_rules_async(
                tx.clone(),
                rules,
                "High-priority Allow rule created for the blocked destination".into(),
            );
        }
    });

    app.on_firewall_rule_toggled({
        let tx = firewall_tx.clone();
        move |id, enabled| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let mut rules = cached.rules.clone();
            let Some(rule) = rules.iter_mut().find(|rule| rule.id == id.as_str()) else {
                return;
            };
            rule.enabled = enabled;
            replace_firewall_rules_async(
                tx.clone(),
                rules,
                format!(
                    "Firewall rule {}",
                    if enabled { "enabled" } else { "disabled" }
                ),
            );
        }
    });

    app.on_firewall_remove_rule({
        let tx = firewall_tx.clone();
        move |id| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let rules = cached
                .rules
                .into_iter()
                .filter(|rule| rule.id != id.as_str())
                .collect::<Vec<_>>();
            replace_firewall_rules_async(tx.clone(), rules, "Firewall rule deleted".into());
        }
    });

    app.on_firewall_group_set_enabled({
        let tx = firewall_tx.clone();
        move |name, enabled| {
            let action_name = name.to_string();
            let success = format!(
                "{} firewall rule group {action_name}",
                if enabled { "Enabled" } else { "Disabled" }
            );
            firewall_group_action_async(
                tx.clone(),
                move || firewall_client::set_rule_group_enabled(action_name, enabled),
                success,
            );
        }
    });

    app.on_firewall_create_group({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let name = app.get_firewall_group_name_text().to_string();
            if name.trim().is_empty() {
                app.set_firewall_error_text("Enter a firewall rule group name first".into());
                return;
            }
            app.set_firewall_group_name_text("".into());
            let success = format!("Created firewall rule group {}", name.trim());
            firewall_group_action_async(
                tx.clone(),
                move || firewall_client::create_rule_group(name),
                success,
            );
        }
    });

    app.on_firewall_rename_group({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |old_name| {
            let Some(app) = weak.upgrade() else { return };
            let new_name = app.get_firewall_group_name_text().to_string();
            if new_name.trim().is_empty() {
                app.set_firewall_error_text(
                    "Enter the new firewall rule group name in the group field first".into(),
                );
                return;
            }
            app.set_firewall_group_name_text("".into());
            let old = old_name.to_string();
            let success = format!("Renamed firewall rule group {old} to {}", new_name.trim());
            firewall_group_action_async(
                tx.clone(),
                move || firewall_client::rename_rule_group(old, new_name),
                success,
            );
        }
    });

    app.on_firewall_delete_group({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |name| {
            let Some(app) = weak.upgrade() else { return };
            if app.get_firewall_group_delete_confirm().as_str() != name.as_str() {
                app.set_firewall_group_delete_confirm(name.clone());
                return;
            }
            app.set_firewall_group_delete_confirm("".into());
            let action_name = name.to_string();
            let success = format!("Deleted firewall rule group {action_name}");
            firewall_group_action_async(
                tx.clone(),
                move || firewall_client::delete_rule_group(action_name),
                success,
            );
        }
    });

    app.on_firewall_export_group({
        let tx = firewall_tx.clone();
        move |name| {
            let Some(cached) = LAST_FIREWALL_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
            else {
                return;
            };
            let Some(group) = cached
                .rule_groups
                .iter()
                .find(|group| group.name == name.as_str())
                .cloned()
            else {
                return;
            };
            let rules = cached
                .rules
                .iter()
                .filter(|rule| rule.group == name.as_str())
                .cloned()
                .collect::<Vec<_>>();
            let export = FirewallGroupImport::new(group, rules);
            let default_name = format!(
                "spacenetmon-{}-firewall-group.json",
                name.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
            );
            let Some(path) = crate::app_file_dialog()
                .add_filter("SpaceNetMon firewall group", &["json"])
                .set_file_name(&default_name)
                .save_file()
            else {
                return;
            };
            let message = match serde_json::to_string_pretty(&export)
                .map_err(|e| e.to_string())
                .and_then(|text| std::fs::write(&path, text).map_err(|e| e.to_string()))
            {
                Ok(()) => format!(
                    "Exported firewall rule group {} with {} rule(s)",
                    name,
                    export.rules.len()
                ),
                Err(e) => format!("Could not export firewall rule group {name}: {e}"),
            };
            let _ = tx.send(FirewallUiMessage::Notice(message));
        }
    });

    app.on_firewall_import_group({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = crate::app_file_dialog()
                .add_filter("SpaceNetMon firewall group", &["json"])
                .pick_file()
            else {
                return;
            };
            let result = std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| parse_firewall_group_import(&text));
            match result {
                Ok(import) => {
                    let preview = format!(
                        "Import {:?} with {} rule(s)? Rules start disabled in a new group.",
                        import.group.name,
                        import.rules.len()
                    );
                    if let Ok(mut pending) = PENDING_GROUP_IMPORT.lock() {
                        *pending = Some(import);
                    }
                    app.set_firewall_group_import_preview(preview.into());
                }
                Err(e) => app.set_firewall_error_text(
                    format!("Could not read firewall group export: {e}").into(),
                ),
            }
        }
    });

    app.on_firewall_cancel_group_import({
        let weak = app.as_weak();
        move || {
            if let Ok(mut pending) = PENDING_GROUP_IMPORT.lock() {
                pending.take();
            }
            if let Some(app) = weak.upgrade() {
                app.set_firewall_group_import_preview("".into());
            }
        }
    });

    app.on_firewall_confirm_group_import({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(import) = PENDING_GROUP_IMPORT
                .lock()
                .ok()
                .and_then(|mut pending| pending.take())
            else {
                app.set_firewall_group_import_preview("".into());
                return;
            };
            let outcome = (|| -> Result<String, String> {
                let status = firewall_client::status()?;
                let group_name = unique_import_group_name(&import.group.name, &status.rule_groups);
                firewall_client::create_rule_group(group_name.clone())?;
                let mut status =
                    firewall_client::set_rule_group_enabled(group_name.clone(), false)?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_millis() as u64)
                    .unwrap_or_default();
                let imported = prepare_imported_rules(import.rules.clone(), &group_name, now);
                let count = imported.len();
                status.rules.extend(imported);
                firewall_client::replace_rules(status.rules)?;
                Ok(format!(
                    "Imported {count} disabled firewall rule(s) into group {group_name}"
                ))
            })();
            app.set_firewall_group_import_preview("".into());
            let message = match outcome {
                Ok(message) => message,
                Err(e) => format!("Could not import firewall rule group: {e}"),
            };
            let _ = tx.send(FirewallUiMessage::Notice(message));
            let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
        }
    });

    app.on_firewall_copy_ruleset({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let text = app.get_firewall_ruleset_text().to_string();
            let copied = !text.is_empty()
                && arboard::Clipboard::new()
                    .and_then(|mut clipboard| clipboard.set_text(text))
                    .is_ok();
            let _ = tx.send(FirewallUiMessage::Notice(if copied {
                "Firewall ruleset copied".into()
            } else {
                "Clipboard unavailable or ruleset is empty".into()
            }));
        }
    });

    app.on_firewall_confirm_apply({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::confirm_apply() {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Firewall safe-apply configuration confirmed".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not confirm firewall apply: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    app.on_tls_apply({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if !app.get_tls_available() {
                app.set_tls_error_text(
                    "TLS inspection is not compiled into the connected daemon build".into(),
                );
                return;
            }
            let base = last_tls_config();
            let enabling = app.get_tls_enabled() && !base.enabled;
            if enabling && !app.get_tls_consent() {
                app.set_tls_error_text(
                    "Confirm that you understand the privacy and security impact before enabling TLS inspection".into(),
                );
                return;
            }
            if app.get_tls_lan_proxy_enabled() && !app.get_tls_lan_proxy_acknowledged() {
                app.set_tls_error_text(
                    "Confirm the LAN proxy exposure acknowledgement before enabling the LAN explicit proxy".into(),
                );
                return;
            }
            match tls_config_from_ui(&app, &base) {
                Ok(config) => {
                    app.set_tls_error_text("".into());
                    send_tls_config(tx.clone(), config);
                }
                Err(e) => app.set_tls_error_text(format!("Invalid TLS inspection settings: {e}").into()),
            }
        }
    });

    app.on_tls_copy_lan_endpoints({
        let tx = firewall_tx.clone();
        move || {
            let endpoints = last_tls_status()
                .map(|status| {
                    let mut endpoints = status
                        .lan_proxy_endpoints
                        .iter()
                        .map(|endpoint| tls_lan_proxy_client_endpoint(endpoint).to_string())
                        .collect::<Vec<_>>();
                    endpoints.sort();
                    endpoints.dedup();
                    endpoints
                })
                .unwrap_or_default();
            let text = endpoints.join("\n");
            let copied = !text.is_empty()
                && arboard::Clipboard::new()
                    .and_then(|mut clipboard| clipboard.set_text(text))
                    .is_ok();
            let _ = tx.send(FirewallUiMessage::Notice(if copied {
                "LAN explicit proxy endpoint(s) copied; configure clients to use one as their CONNECT proxy".into()
            } else {
                "No active LAN explicit proxy endpoint to copy (or clipboard unavailable)".into()
            }));
        }
    });

    app.on_tls_lan_binding_selected({
        let tx = firewall_tx.clone();
        let weak = app.as_weak();
        move |index| {
            if index <= 0 {
                return;
            }
            let Some(app) = weak.upgrade() else { return };
            let Some(candidate) = app
                .get_tls_lan_binding_model()
                .row_data(index as usize)
                .map(|value| value.to_string())
            else {
                return;
            };
            let candidate = candidate.trim();
            if !candidate.contains('=') {
                return;
            }
            let current = app.get_tls_lan_proxy_bindings_text();
            let duplicate = current
                .split([',', '\n', ';'])
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .any(|entry| entry.eq_ignore_ascii_case(candidate));
            if duplicate {
                let _ = tx.send(FirewallUiMessage::Notice(format!(
                    "LAN proxy binding {candidate} is already present"
                )));
                return;
            }
            let updated = if current.trim().is_empty() {
                candidate.to_string()
            } else {
                format!("{}, {}", current.trim().trim_end_matches(','), candidate)
            };
            app.set_tls_lan_proxy_bindings_text(updated.into());
            app.set_tls_error_text("".into());
            let _ = tx.send(FirewallUiMessage::Notice(format!(
                "Added exact LAN proxy binding {candidate}"
            )));
        }
    });

    app.on_tls_export_ca({
        let tx = firewall_tx.clone();
        move || {
            let Some(path) = crate::app_file_dialog()
                .add_filter("PEM certificate", &["pem", "crt"])
                .set_file_name("spacenetmon-local-tls-ca.pem")
                .save_file()
            else {
                return;
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let outcome = firewall_client::export_tls_ca().and_then(|pem| {
                    std::fs::write(&path, pem).map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Exported the local TLS inspection CA to {}. Install it only on devices/browsers you intentionally inspect.",
                        path.display()
                    ))
                });
                let message = outcome.unwrap_or_else(|e| format!("Could not export TLS inspection CA: {e}"));
                let _ = tx.send(FirewallUiMessage::Notice(message));
                let _ = tx.send(FirewallUiMessage::TlsStatus(firewall_client::tls_status()));
            });
        }
    });

    app.on_tls_rotate_ca({
        let tx = firewall_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::rotate_tls_ca() {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "TLS inspection CA rotated; previously trusted devices must install the new CA".into(),
                    ));
                    let _ = tx.send(FirewallUiMessage::TlsStatus(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not rotate TLS inspection CA: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::TlsStatus(firewall_client::tls_status()));
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use snm_app::security::ThreatIndicatorInfo;

    #[test]
    fn install_path_insecurity_uses_exact_keyed_warning_in_existing_diagnostic_area() {
        let mut status = snm_core::FirewallDaemonStatus {
            warnings: vec!["existing warning".into()],
            ..Default::default()
        };
        assert_eq!(firewall_diagnostic_text(&status), "existing warning");

        status.install_path_insecure = true;
        assert_eq!(
            firewall_diagnostic_text(&status),
            "The firewall service is installed in a folder that other users can change. · existing warning"
        );

        status.warnings.clear();
        assert_eq!(
            firewall_diagnostic_text(&status),
            "The firewall service is installed in a folder that other users can change."
        );

        status.warnings = vec![
            "The firewall service is installed in a folder that other users can change.".into(),
        ];
        assert_eq!(
            firewall_diagnostic_text(&status),
            "The firewall service is installed in a folder that other users can change."
        );

        status.last_error = "last error wins".into();
        assert_eq!(firewall_diagnostic_text(&status), "last error wins");
    }

    #[test]
    fn pf_enforcement_states_use_exact_keyed_text_in_existing_diagnostic_area() {
        use snm_core::{PfEnforcementState, PfEnforcementStatus, PfNotEnforcingReason};

        let cases = [
            (
                PfEnforcementState::Enforcing,
                false,
                "Firewall rules are active.",
            ),
            (
                PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
                false,
                "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
            ),
            (
                PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
                true,
                "The firewall rules are not active. The app could not restore the link to them.",
            ),
            (
                PfEnforcementState::NotEnforcing(PfNotEnforcingReason::PfDisabled),
                false,
                "The firewall rules are not active. The macOS packet filter is switched off.",
            ),
            (
                PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorEmpty),
                false,
                "The firewall rules are not active. The rule set loaded into macOS is empty.",
            ),
            (
                PfEnforcementState::Unknown,
                false,
                "The app could not check whether the firewall rules are active.",
            ),
        ];
        for (state, repair_exhausted, expected) in cases {
            let status = snm_core::FirewallDaemonStatus {
                pf_enforcement: Some(PfEnforcementStatus {
                    state,
                    repair_exhausted,
                }),
                ..Default::default()
            };
            assert_eq!(firewall_diagnostic_text(&status), expected);
        }

        let mut status = snm_core::FirewallDaemonStatus {
            pf_enforcement: Some(PfEnforcementStatus {
                state: PfEnforcementState::Enforcing,
                repair_exhausted: false,
            }),
            warnings: vec!["existing warning".into()],
            ..Default::default()
        };
        assert_eq!(
            firewall_diagnostic_text(&status),
            "Firewall rules are active. · existing warning"
        );
        status.last_error = "apply failed".into();
        assert_eq!(
            firewall_diagnostic_text(&status),
            "Firewall rules are active. · apply failed"
        );
    }

    /// CAT-08: built-in service groups expand to their catalog-covered
    /// domains at display time; non-catalog groups stay empty.
    #[test]
    fn builtin_group_coverage_lists_catalog_domains() {
        let catalog = crate::catalog::Catalog::load();
        if catalog.status != "ready" {
            return;
        }
        let coverage = builtin_group_coverage_text(&catalog, "System updates");
        assert!(
            coverage.contains("*."),
            "System updates coverage lacks domain suffixes: {coverage}"
        );
        let time = builtin_group_coverage_text(&catalog, "Time sync");
        assert!(
            time.contains("ntp") || time.contains("time."),
            "Time sync coverage lacks a time-service domain: {time}"
        );
        assert!(builtin_group_coverage_text(&catalog, "Local network").is_empty());
        assert!(builtin_group_coverage_text(&catalog, "User rules").is_empty());
    }

    #[test]
    fn firewall_port_ranges_and_custom_services_are_validated() {
        let ranges = parse_firewall_port_ranges("80, 8000-8010").unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[1].end, 8010);
        assert!(parse_firewall_port_ranges("9000-8000").is_err());
        assert!(parse_firewall_port_ranges("0").is_err());
        let service =
            custom_firewall_service("Game server", "27015", 1, 2, "192.168.1.0/24", "eno1")
                .unwrap();
        assert_eq!(service.protocol, "udp");
        assert!(matches!(
            service.source,
            snm_core::InboundSource::Cidr { .. }
        ));
        assert!(service.id.starts_with("custom-"));
        let lan_default = custom_firewall_service("LAN service", "8080", 0, 0, "", "").unwrap();
        assert!(matches!(lan_default.source, snm_core::InboundSource::Lan));
        let anyone = custom_firewall_service("Public service", "8080", 0, 1, "", "").unwrap();
        assert!(matches!(anyone.source, snm_core::InboundSource::Anyone));
        assert!(anyone_exposure_needs_confirmation(1, false));
        assert!(!anyone_exposure_needs_confirmation(1, true));
        assert!(!anyone_exposure_needs_confirmation(0, false));
    }

    #[test]
    fn listener_allow_enables_presets_or_creates_lan_scoped_custom_service() {
        let mut services = snm_core::inbound_service_presets();
        assert_eq!(
            enable_inbound_listener_service(&mut services, "tcp", 22),
            "ssh"
        );
        let ssh = services.iter().find(|service| service.id == "ssh").unwrap();
        assert!(ssh.enabled);
        assert_eq!(
            enable_inbound_listener_service(&mut services, "udp", 5354),
            "custom-listen-udp-5354"
        );
        let custom = services
            .iter()
            .find(|service| service.id == "custom-listen-udp-5354")
            .unwrap();
        assert!(custom.enabled);
        assert!(matches!(&custom.source, snm_core::InboundSource::Lan));
        assert_eq!(custom.ports, vec![snm_core::PortRange::single(5354)]);
    }

    #[test]
    fn remote_session_cutoff_risk_requires_restrictive_policy_active_session_and_missing_service() {
        let mut services = snm_core::inbound_service_presets();
        assert!(firewall_ssh_cutoff_risk_for_detected_ports(
            true,
            "drop",
            &services,
            &[22]
        ));
        services
            .iter_mut()
            .find(|service| service.id == "ssh")
            .unwrap()
            .enabled = true;
        assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
            true,
            "drop",
            &services,
            &[22]
        ));
        assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
            true,
            "allow_all",
            &services,
            &[22]
        ));
        assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
            false,
            "drop",
            &services,
            &[22]
        ));
        assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
            true,
            "drop",
            &services,
            &[]
        ));
    }

    fn import_group_fixture() -> FirewallGroupImport {
        FirewallGroupImport::new(
            snm_core::FirewallRuleGroup {
                name: "Lab rules".into(),
                enabled: true,
                built_in: false,
                protected: false,
                note: String::new(),
            },
            vec![snm_core::FirewallRule {
                id: "rule".into(),
                enabled: true,
                action: snm_core::RuleAction::Block,
                direction: snm_core::RuleDirection::Outbound,
                group: "Lab rules".into(),
                ..Default::default()
            }],
        )
    }

    #[test]
    fn firewall_group_export_is_versioned_and_import_rejects_malformed_input() {
        let export = import_group_fixture();
        let encoded = serde_json::to_string_pretty(&export).unwrap();
        let decoded = parse_firewall_group_import(&encoded).unwrap();
        assert_eq!(decoded.format, "spacenetmon-firewall-group");
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.rules.len(), 1);
        assert!(parse_firewall_group_import("not json").is_err());
        assert!(parse_firewall_group_import("{\"format\":\"other\",\"version\":1}").is_err());
        let mut wrong_version = serde_json::to_value(&export).unwrap();
        wrong_version["version"] = serde_json::json!(2);
        assert!(parse_firewall_group_import(&wrong_version.to_string()).is_err());
        let mut empty = serde_json::to_value(&export).unwrap();
        empty["rules"] = serde_json::json!([]);
        assert!(parse_firewall_group_import(&empty.to_string()).is_err());
    }

    #[test]
    fn imported_rules_start_disabled_in_the_new_group_without_hit_metadata() {
        let mut import = import_group_fixture();
        import.rules[0].hit_count = 99;
        import.rules[0].last_hit_unix_ms = 12345;
        let prepared = prepare_imported_rules(import.rules, "Lab rules imported", 777);
        assert_eq!(prepared.len(), 1);
        assert!(!prepared[0].enabled);
        assert_eq!(prepared[0].group, "Lab rules imported");
        assert_eq!(prepared[0].hit_count, 0);
        assert_eq!(prepared[0].last_hit_unix_ms, 0);
        assert_ne!(prepared[0].id, "rule");
        assert_eq!(prepared[0].created_unix_ms, 777);
    }

    #[test]
    fn import_group_names_never_overwrite_same_name_and_stay_bounded() {
        let group = |name: &str| snm_core::FirewallRuleGroup {
            name: name.into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        };
        let existing = vec![group("Lab rules imported"), group("Lab rules imported 2")];
        assert_eq!(
            unique_import_group_name("Lab rules", &existing),
            "Lab rules imported 3"
        );
        assert_eq!(
            unique_import_group_name("Lab rules", &[]),
            "Lab rules imported"
        );
        let long = unique_import_group_name(&"é".repeat(120), &[]);
        assert!(long.len() <= 96, "{} bytes", long.len());
        assert!(long.ends_with(" imported"));
    }
    #[test]
    fn threat_snapshot_extraction_canonicalizes_numeric_entries_and_counts_domains() {
        let entry = |kind: &str, value: &str| crate::models::BlacklistEntry {
            id: 1,
            kind: kind.into(),
            value: value.into(),
            source: "test".into(),
            enabled: true,
            usage_count: 0,
            last_used: 0,
        };
        let mut ips = std::collections::BTreeSet::new();
        let mut cidrs = std::collections::BTreeSet::new();
        let mut ipports = std::collections::BTreeSet::new();
        let mut domains = std::collections::BTreeSet::new();
        for entry in [
            entry("domain", "Example.COM"),
            entry("ip", "192.0.2.1"),
            entry("cidr", "192.0.2.129/24"),
            entry("ipport", "[2001:db8::1]:443"),
        ] {
            add_threat_firewall_entry(&entry, &mut ips, &mut cidrs, &mut ipports, &mut domains)
                .unwrap();
        }
        assert_eq!(domains.len(), 1);
        assert!(domains.contains("example.com"));
        assert!(ips.contains("192.0.2.1"));
        assert!(cidrs.contains("192.0.2.0/24"));
        assert!(ipports.contains("[2001:db8::1]:443"));
        assert!(
            add_threat_firewall_entry(
                &entry("ipport", "2001:db8::1:443"),
                &mut ips,
                &mut cidrs,
                &mut ipports,
                &mut domains,
            )
            .is_err()
        );
    }

    #[test]
    fn firewall_rule_destinations_and_optional_ports_are_validated() {
        assert_eq!(firewall_rule_destination("any").unwrap(), None);
        assert_eq!(
            firewall_rule_destination("192.0.2.10").unwrap(),
            Some("192.0.2.10".to_string())
        );
        assert!(firewall_rule_destination("192.0.2.0/24").is_ok());
        assert!(firewall_rule_destination("192.0.2.0/33").is_err());
        assert_eq!(
            firewall_rule_destination("example.com").unwrap(),
            Some("example.com".into())
        );
        assert_eq!(
            firewall_rule_destination("*.example.com").unwrap(),
            Some("*.example.com".into())
        );
        assert!(firewall_rule_destination("bad host").is_err());
        assert!(parse_optional_firewall_port_ranges("").unwrap().is_empty());
        assert_eq!(
            parse_optional_firewall_port_ranges("443,8000-8010")
                .unwrap()
                .len(),
            2
        );
        assert!(parse_optional_firewall_port_ranges("9000-8000").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rendered_ruleset_includes_external_inventory_and_flowtable_warning() {
        let status = snm_core::FirewallDaemonStatus {
            input_policy: "allow_all".into(),
            mode: "silent_allow".into(),
            external_firewall: snm_core::ExternalFirewallReport {
                objects: vec![snm_core::ExternalFirewallObject {
                    implementation: "libvirt".into(),
                    kind: "forwarding chain".into(),
                    object: "inet libvirt chain LIBVIRT_FWD".into(),
                    detail: "forward hook; iifname \"virbr0\" counter accept".into(),
                }],
                flowtables: vec![snm_core::NftFlowtableOffload {
                    family: "inet".into(),
                    table: "offload".into(),
                    name: "fastpath".into(),
                    devices: vec!["eth0".into()],
                    forward_chains: vec!["inet offload chain forward".into()],
                }],
                truncated: false,
            },
            ..Default::default()
        };
        let text = rendered_ruleset_text(&status);
        assert!(text.contains("Detected external forwarding/NAT inventory"));
        assert!(text.contains("A drop in any of these tables remains final"));
        assert!(text.contains("libvirt · forwarding chain"));
        assert!(text.contains("virbr0"));
        assert!(text.contains("WARNING: flowtable inet offload fastpath"));
        assert!(text.contains("Detected read-only; not disabled"));
    }

    #[test]
    fn forwarding_traffic_detail_reports_tracking_and_scan_time() {
        let status = snm_core::FirewallDaemonStatus {
            forwarding_traffic: snm_core::FirewallForwardingTrafficStatus {
                available: true,
                detail: "kernel counters".into(),
                scanned_unix_ms: 1_700_000_000_000,
                tracked_devices: 3,
                top_talker_limit: 16,
                ..Default::default()
            },
            ..Default::default()
        };
        let detail = forwarding_traffic_detail_text(&status);
        assert!(detail.contains("Tracking 3 forwarded-device address(es)"));
        assert!(detail.contains("showing at most 16"));
        assert!(detail.contains("Last kernel read at"));
    }

    #[test]
    fn macos_ruleset_preview_renders_pf_anchor() {
        let status = snm_core::FirewallDaemonStatus {
            input_policy: "allow_all".into(),
            mode: "silent_allow".into(),
            essential_dns_upstreams: vec![snm_core::EssentialDnsUpstream {
                address: "192.0.2.53:853".parse().unwrap(),
                protocol: "tcp".into(),
            }],
            ..Default::default()
        };
        let text = rendered_macos_ruleset_text(&status);
        assert!(text.contains("pass out quick proto tcp from self to 192.0.2.53 port 853"));
        assert!(text.contains("project-owned pf anchor"));
    }

    #[test]
    fn windows_ruleset_preview_is_not_reported_as_unimplemented() {
        let status = snm_core::FirewallDaemonStatus {
            backend: "windows-wfp".into(),
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            ..Default::default()
        };
        let text = rendered_windows_ruleset_text(&status);
        assert!(text.contains("Windows WFP policy projection"));
        assert!(!text.contains("not implemented on this platform"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rendered_ruleset_includes_essential_dns_upstreams() {
        let status = snm_core::FirewallDaemonStatus {
            input_policy: "allow_all".into(),
            mode: "silent_allow".into(),
            essential_dns_upstreams: vec![snm_core::EssentialDnsUpstream {
                address: "192.0.2.53:853".parse().unwrap(),
                protocol: "tcp".into(),
            }],
            ..Default::default()
        };
        let text = rendered_ruleset_text(&status);
        assert!(text.contains("ip daddr 192.0.2.53 tcp dport 853"));
    }

    #[test]
    fn tls_ca_expiry_status_is_explicit() {
        assert_eq!(tls_ca_status_text(false, 0), "no local CA");
        assert!(tls_ca_status_text(true, -1).contains("CA expired"));
        assert!(tls_ca_status_text(true, 7).contains("rotate soon"));
        assert_eq!(
            tls_ca_status_text(true, 90),
            "CA present · expires in 90 day(s)"
        );
    }

    #[test]
    fn firewall_user_names_are_validated() {
        assert!(firewall_user_name_valid("root"));
        assert!(firewall_user_name_valid("1000"));
        assert!(firewall_user_name_valid("service-account_1"));
        assert!(!firewall_user_name_valid(""));
        assert!(!firewall_user_name_valid("two words"));
        assert!(!firewall_user_name_valid("domain\\user"));
        assert!(!firewall_user_name_valid(&"x".repeat(65)));
    }
    #[test]
    fn tls_ui_application_scope_round_trips_ui_owned_entries_only() {
        let path = "/usr/bin/example";
        let mut config = snm_core::TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: tls_application_scope_id(path, None),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: path.into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: tls_application_scope_id("/usr/bin/python3", Some("/opt/tool/main.py")),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/python3".into(),
            application_script: Some("/opt/tool/main.py".into()),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "expert-app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/expert".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        assert_eq!(
            tls_ui_app_scope_text(&config),
            "/usr/bin/example, /usr/bin/python3 | /opt/tool/main.py"
        );
        assert!(tls_application_scope_id(path, None).len() <= 96);
        assert_ne!(
            tls_application_scope_id("/usr/bin/python3", None),
            tls_application_scope_id("/usr/bin/python3", Some("/opt/tool/main.py"))
        );
    }

    fn fw07_test_rule(
        id: &str,
        action: snm_core::RuleAction,
        group: &str,
    ) -> snm_core::FirewallRule {
        snm_core::FirewallRule {
            id: id.into(),
            enabled: true,
            action,
            direction: snm_core::RuleDirection::Outbound,
            program: None,
            program_sha256: None,
            program_script: None,
            program_script_sha256: None,
            remote_host: Some("192.0.2.10".into()),
            remote_port: None,
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            user: None,
            interface: None,
            lifetime: snm_core::RuleLifetime::Permanent,
            priority: snm_core::RulePriority::Normal,
            group: group.into(),
            note: String::new(),
            created_unix_ms: 0,
            hit_count: 0,
            lifetime_hit_baseline: 0,
            last_hit_unix_ms: 0,
        }
    }

    fn fw07_blocked_event(
        kind: &str,
        subject: &str,
        rule_id: Option<String>,
    ) -> snm_core::FirewallBlockedConnection {
        snm_core::FirewallBlockedConnection {
            id: "event".into(),
            time_unix_ms: 1,
            process_name: "example".into(),
            pid: Some(10),
            process_path: Some("/usr/bin/example".into()),
            source: "192.0.2.1".into(),
            source_port: Some(40000),
            destination: "192.0.2.10".into(),
            destination_port: Some(443),
            protocol: "tcp".into(),
            direction: "outbound".into(),
            rule_id,
            reason: "blocked".into(),
            decision_source: "test evidence".into(),
            decision_kind: kind.into(),
            decision_subject: subject.into(),
            decision_rule_action: String::new(),
            decision_rule_group: String::new(),
            count: 1,
        }
    }

    #[test]
    fn fw02_blocked_decision_uses_exact_rule_group_mode_policy_fallback_and_unknown() {
        let mut status = snm_core::FirewallDaemonStatus::default();
        status.rules.push(fw07_test_rule(
            "rule-a",
            snm_core::RuleAction::Reject,
            "User rules",
        ));
        let sources = ThreatIndicatorSourceMap::new();
        let mut rule_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
        rule_event.decision_rule_action = "reject".into();
        rule_event.decision_rule_group = "User rules".into();
        assert_eq!(
            blocked_decision_explanation(&status, &rule_event, &sources),
            "reject rule \"rule-a\" in group \"User rules\""
        );
        let legacy_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
        assert!(
            blocked_decision_explanation(&status, &legacy_event, &sources)
                .contains("decision-time action and group are unavailable")
        );
        let mut historical_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
        historical_event.decision_rule_action = "reject".into();
        historical_event.decision_rule_group = "Original group".into();
        assert_eq!(
            blocked_decision_explanation(&status, &historical_event, &sources),
            "reject rule \"rule-a\" in group \"Original group\""
        );

        let mode_event = fw07_blocked_event("mode_default", "silent_deny", None);
        assert_eq!(
            blocked_decision_explanation(&status, &mode_event, &sources),
            "the silent-deny outbound mode default"
        );
        let input_event = fw07_blocked_event("input_policy", "drop", None);
        assert_eq!(
            blocked_decision_explanation(&status, &input_event, &sources),
            "the inbound input policy Drop"
        );
        let timeout_event = fw07_blocked_event("ask_timeout_fallback", "30", None);
        assert!(
            blocked_decision_explanation(&status, &timeout_event, &sources)
                .contains("timeout fallback after 30 seconds")
        );
        let unknown_event = fw07_blocked_event("", "", None);
        let unknown = blocked_decision_explanation(&status, &unknown_event, &sources);
        assert!(unknown.contains("unknown or legacy"));
        assert!(!unknown.contains("rule-a"));

        status.blocked.push(rule_event.clone());
        let conn = crate::models::Connection {
            app: "example".into(),
            exe: "/usr/bin/example".into(),
            pid: 10,
            proto: "TCP".into(),
            local_ip: "192.0.2.1".into(),
            local_port: 40000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            ..Default::default()
        };
        assert!(exact_blocked_event_for_connection(&status, &conn).is_some());
        let mut other_tuple = conn.clone();
        other_tuple.local_port = 40001;
        assert!(exact_blocked_event_for_connection(&status, &other_tuple).is_none());
        let mut incomplete_event = status.blocked[0].clone();
        incomplete_event.source.clear();
        status.blocked[0] = incomplete_event;
        assert!(exact_blocked_event_for_connection(&status, &conn).is_none());

        status.blocked[0] = rule_event.clone();
        let mut conflicting = rule_event.clone();
        conflicting.id = "other".into();
        conflicting.decision_kind = "mode_default".into();
        conflicting.decision_subject = "silent_deny".into();
        status.blocked.push(conflicting);
        assert!(exact_blocked_event_for_connection(&status, &conn).is_none());
    }

    #[test]
    fn fw02_protected_essentials_are_exact_or_withheld_when_bypass_makes_them_ambiguous() {
        let mut status = snm_core::FirewallDaemonStatus::default();
        status
            .essential_dns_upstreams
            .push(snm_core::EssentialDnsUpstream {
                address: std::net::SocketAddr::from(([192, 0, 2, 53], 53)),
                protocol: "udp".into(),
            });
        let mut conn = crate::models::Connection {
            proto: "udp".into(),
            local_port: 68,
            remote_ip: "255.255.255.255".into(),
            remote_port: 67,
            ..Default::default()
        };
        assert_eq!(
            protected_essential_decision(&status, &conn).as_deref(),
            Some("the protected Essentials DHCP accept rule")
        );
        conn.remote_port = 68;
        assert!(protected_essential_decision(&status, &conn).is_none());
        conn.remote_port = 67;

        conn.state = "Established".into();
        assert!(
            protected_essential_decision(&status, &conn)
                .unwrap()
                .contains("original new-connection evidence is unavailable")
        );

        conn.state = String::new();
        conn.local_port = 40000;
        conn.remote_ip = "192.0.2.53".into();
        conn.remote_port = 53;
        assert!(
            protected_essential_decision(&status, &conn)
                .unwrap()
                .contains("DNS-upstream")
        );
        status.dns_bypass_active = true;
        assert!(protected_essential_decision(&status, &conn).is_none());
    }

    #[test]
    fn fw02_threat_decision_names_exact_synchronized_lists_or_unavailable() {
        let status = snm_core::FirewallDaemonStatus::default();
        let mut sources = ThreatIndicatorSourceMap::new();
        sources.insert(
            ("ip".into(), "192.0.2.10".into()),
            ThreatIndicatorInfo {
                sources: vec!["https://example.test/threat.txt".into()],
                ..ThreatIndicatorInfo::default()
            },
        );
        let event = fw07_blocked_event("threat_indicator", "ip:192.0.2.10", None);
        let text = blocked_decision_explanation(&status, &event, &sources);
        assert!(text.contains("ip:192.0.2.10"));
        assert!(text.contains("https://example.test/threat.txt"));
        let missing = fw07_blocked_event("threat_indicator", "ip:198.51.100.7", None);
        assert!(
            blocked_decision_explanation(&status, &missing, &sources)
                .contains("exact list unknown")
        );
    }

    fn fw07_activity(key: &str, ip: &str, port: u16) -> crate::models::StoredConnectionActivity {
        crate::models::StoredConnectionActivity {
            first_seen: 1,
            last_seen: 2,
            conn: crate::models::Connection {
                key: key.into(),
                app: "example".into(),
                exe: String::new(),
                pid: 0,
                proto: "tcp".into(),
                local_ip: "192.0.2.1".into(),
                local_port: 40000,
                remote_ip: ip.into(),
                remote_port: port,
                remote_host: "-".into(),
                state: "ESTABLISHED".into(),
                is_local: false,
                service: String::new(),
                service_category: String::new(),
            },
        }
    }

    #[test]
    fn fw25_ask_offers_are_bounded_destination_only_when_identity_unreliable_and_not_preselected() {
        let activity = (0..20)
            .map(|index| fw07_activity(&format!("k{index}"), &format!("192.0.2.{index}"), 443))
            .collect::<Vec<_>>();
        let enabled = HashSet::from(["User rules".to_string()]);
        let offers = build_ask_mode_offers(activity, &[], &enabled, ASK_MODE_OFFER_LIMIT);
        assert_eq!(offers.len(), ASK_MODE_OFFER_LIMIT);
        assert!(offers.iter().all(|offer| offer.identity.is_none()));
        let rows = ask_offer_rows(&offers, &HashSet::new());
        assert!(rows.iter().all(|row| !row.selected));
        assert!(
            rows.iter()
                .all(|row| row.scope.contains("destination-only"))
        );
    }

    #[test]
    fn fw25_ask_offers_deduplicate_existing_covering_allows_and_create_only_narrow_rules() {
        let mut covering = fw07_test_rule("existing", snm_core::RuleAction::Allow, "User rules");
        covering.remote_host = Some("192.0.2.0/24".into());
        let enabled = HashSet::from(["User rules".to_string()]);
        let activity = vec![
            fw07_activity("a", "192.0.2.10", 443),
            fw07_activity("duplicate", "192.0.2.10", 443),
        ];
        assert!(build_ask_mode_offers(activity.clone(), &[covering], &enabled, 8).is_empty());

        let offers = build_ask_mode_offers(activity, &[], &enabled, 8);
        assert_eq!(offers.len(), 1);
        let mut status = snm_core::FirewallDaemonStatus::default();
        status.rule_groups.push(snm_core::FirewallRuleGroup {
            name: "User rules".into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        });
        let selected = HashSet::from([offers[0].key.clone()]);
        assert_eq!(
            create_selected_ask_offer_rules(&mut status, &offers, &selected),
            AskOfferCreationOutcome {
                created: 1,
                skipped_stale_identity: 0,
            }
        );
        let rule = &status.rules[0];
        assert!(matches!(rule.action, snm_core::RuleAction::Allow));
        assert_eq!(rule.remote_host.as_deref(), Some("192.0.2.10"));
        assert_eq!(rule.remote_ports, vec![snm_core::PortRange::single(443)]);
        assert_eq!(rule.protocol.as_deref(), Some("tcp"));
        assert!(rule.program.is_none());
        assert!(rule.note.contains("destination-scoped"));
        // A second attempt deduplicates instead of adding another allow.
        assert_eq!(
            create_selected_ask_offer_rules(&mut status, &offers, &selected),
            AskOfferCreationOutcome::default()
        );
        assert_eq!(status.rules.len(), 1);

        let mut pinned_cover = fw07_test_rule("pinned", snm_core::RuleAction::Allow, "User rules");
        pinned_cover.remote_host = Some("192.0.2.10".into());
        pinned_cover.program = Some("/usr/bin/example".into());
        pinned_cover.program_sha256 = Some("matching".into());
        let mut app_offer = offers[0].clone();
        app_offer.identity = Some(AskProgramIdentity {
            program: "/usr/bin/example".into(),
            program_sha256: Some("matching".into()),
            script: None,
            script_sha256: None,
        });
        assert!(enabled_allow_rule_covers_offer(
            &pinned_cover,
            &app_offer,
            &enabled
        ));
        pinned_cover.program_sha256 = Some("different".into());
        assert!(!enabled_allow_rule_covers_offer(
            &pinned_cover,
            &app_offer,
            &enabled
        ));
        pinned_cover.program_sha256 = None;
        app_offer.identity.as_mut().unwrap().script = Some("/opt/example/tool.py".into());
        assert!(!enabled_allow_rule_covers_offer(
            &pinned_cover,
            &app_offer,
            &enabled
        ));
        // Unselected offers never create rules.
        let mut empty_status = status.clone();
        empty_status.rules.clear();
        assert_eq!(
            create_selected_ask_offer_rules(&mut empty_status, &offers, &HashSet::new()),
            AskOfferCreationOutcome::default()
        );
        assert!(empty_status.rules.is_empty());
    }

    #[test]
    fn fw25_disabled_user_rules_group_rejects_offer_apply_without_mode_change() {
        let mut status = snm_core::FirewallDaemonStatus::default();
        assert!(user_rules_group_accepts_ask_offers(&status));
        status.rule_groups.push(snm_core::FirewallRuleGroup {
            name: "User rules".into(),
            enabled: false,
            built_in: false,
            protected: false,
            note: String::new(),
        });
        assert!(!user_rules_group_accepts_ask_offers(&status));
    }

    #[test]
    fn fw25_cancelled_review_preserves_prior_mode_without_starting_safe_apply() {
        let status = ask_mode_cancelled_status("Silent deny");
        assert!(status.contains("not enabled"));
        assert!(status.contains("no allow rules were created"));
        assert!(status.contains("no safe-apply change was started"));
        assert!(status.contains("'Silent deny' remains unchanged"));
    }
    #[test]
    fn fd05_randomized_or_shared_mac_creation_falls_back_to_ip_identity() {
        let stable_mac = "3c:22:fb:44:55:66";
        let randomized_mac = "3e:22:fb:44:55:66";
        assert!(forwarded_device_creation_prefers_mac(
            true, stable_mac, false
        ));
        assert!(!forwarded_device_creation_prefers_mac(
            true,
            randomized_mac,
            false
        ));
        assert!(!forwarded_device_creation_prefers_mac(
            true, stable_mac, true
        ));
        assert!(!forwarded_device_creation_prefers_mac(
            false, stable_mac, false
        ));
        assert!(!forwarded_device_creation_prefers_mac(true, "", false));
    }

    #[test]
    fn firewall_connection_error_is_explained_without_raw_ipc_text() {
        let text = firewall_error_message_for_display(
            "cannot connect to spacenetmond: No such file or directory (os error 2)",
        );
        assert!(text.contains("optional protection service is unavailable"));
        assert!(text.contains("normal network access is not affected"));
        assert!(text.contains("Install service"));
        assert!(!text.contains("cannot connect to spacenetmond"));
        assert!(!text.contains("os error"));
    }

    #[test]
    fn firewall_non_connection_errors_remain_specific() {
        let text =
            firewall_error_message_for_display("rule validation failed: port range is invalid");
        assert_eq!(text, "rule validation failed: port range is invalid");
    }

    #[test]
    fn pf09_repeated_identical_daemon_errors_are_not_ui_events() {
        let mut last_error = None;
        let first: Result<(), String> = Err("unavailable".into());
        assert!(should_forward_daemon_result(&first, &mut last_error));
        assert!(!should_forward_daemon_result(&first, &mut last_error));

        let changed: Result<(), String> = Err("permission denied".into());
        assert!(should_forward_daemon_result(&changed, &mut last_error));
        let recovered: Result<(), String> = Ok(());
        assert!(should_forward_daemon_result(&recovered, &mut last_error));
        assert_eq!(last_error, None);
        assert!(should_forward_daemon_result(&first, &mut last_error));
    }

    #[test]
    fn pf09_only_repeated_empty_prompt_lists_are_collapsed() {
        let mut last_empty = false;
        assert!(should_forward_prompts(true, &mut last_empty));
        assert!(!should_forward_prompts(true, &mut last_empty));
        assert!(should_forward_prompts(false, &mut last_empty));
        assert!(
            should_forward_prompts(false, &mut last_empty),
            "live prompts keep their countdown refreshes"
        );
        assert!(should_forward_prompts(true, &mut last_empty));
        assert!(!should_forward_prompts(true, &mut last_empty));
    }

    #[test]
    fn pf09_status_worker_uses_visible_fast_and_hidden_slow_waits() {
        assert_eq!(firewall_status_wait(false, false), Duration::from_secs(2));
        assert_eq!(firewall_status_wait(true, false), Duration::from_secs(10));
        assert_eq!(
            firewall_status_wait(true, true),
            Duration::from_secs(2),
            "Ask-mode prompts can expire before a ten-second hidden poll"
        );
    }

    #[test]
    fn pf09_sync_worker_prefers_retry_deadline_then_hidden_backoff() {
        assert_eq!(
            sync_wait_interval(false, Some(Duration::from_millis(250))),
            Duration::from_millis(250)
        );
        assert_eq!(sync_wait_interval(false, None), Duration::from_secs(30));
        assert_eq!(sync_wait_interval(true, None), Duration::from_secs(120));
    }

    #[test]
    fn cov05_firewall_parser_and_row_edge_matrix() {
        assert!(parse_firewall_port_ranges("not-a-port").is_err());
        assert!(parse_firewall_port_ranges("80-not-a-port").is_err());
        assert!(firewall_rule_destination("not-an-ip/24").is_err());
        assert!(firewall_rule_destination("192.0.2.1/not-bits").is_err());
        assert_eq!(
            firewall_system_account_name(),
            if cfg!(target_os = "windows") {
                "SYSTEM"
            } else {
                "root"
            }
        );

        let sparse_rule = snm_core::FirewallRule::default();
        let row = firewall_rule_row(&sparse_rule);
        assert_eq!(row.destination.as_str(), "any");
        assert_eq!(row.protocol.as_str(), "any");
        assert_eq!(row.interface.as_str(), "all interfaces");
        assert_eq!(row.ports.as_str(), "any");

        let service = crate::catalog::CatalogServiceEntry {
            name: "cov05-service".into(),
            display_name: "COV05 service".into(),
            category: "web".into(),
            summary: "coverage summary".into(),
            icon: String::new(),
            domains: vec![
                ("cov05.example".into(), false),
                ("sub.cov05.example".into(), true),
                ("a.cov05.example".into(), false),
                ("b.cov05.example".into(), false),
                ("c.cov05.example".into(), false),
            ],
        };
        let expansion = catalog_service_expansion_text(&service);
        assert!(expansion.contains("*.sub.cov05.example"));
        assert!(expansion.contains("+1 more"));

        assert_eq!(
            parse_forwarding_interfaces("eth0, eth1, eth0,,eth2"),
            vec!["eth0", "eth1", "eth2"]
        );
        assert_eq!(
            parse_lan_dns_subnets("192.0.2.0/24, 198.51.100.0/24;192.0.2.0/24"),
            vec!["192.0.2.0/24", "198.51.100.0/24"]
        );
        assert_eq!(
            parse_forwarded_device_ips("192.0.2.1 192.0.2.1,2001:db8::1").unwrap(),
            vec!["192.0.2.1", "2001:db8::1"]
        );
        assert!(parse_forwarded_device_ips("not-an-ip").is_err());
        assert!(forwarded_device_form_scope("not-a-network").is_err());
        assert!(forwarded_device_form_scope("0.0.0.0/0").is_err());
        assert_eq!(
            forwarded_device_form_scope("192.0.2.1/24").unwrap(),
            Some("192.0.2.0/24".into())
        );
        assert_eq!(forwarded_device_form_scope("any").unwrap(), None);
    }

    #[test]
    fn cov05_firewall_forwarded_rule_and_identity_edges() {
        let mut rule = snm_core::ForwardedDeviceRule {
            id: "cov05-forwarded".into(),
            device_ref: "cov05-device".into(),
            label: "COV05 forwarded".into(),
            device_ips: vec!["192.0.2.10".into()],
            action: snm_core::ForwardedDeviceRuleAction::Drop,
            protocol: Some("tcp".into()),
            remote_ports: vec![snm_core::PortRange { start: 22, end: 22 }],
            enabled: true,
            ..Default::default()
        };
        let mut status = snm_core::FirewallDaemonStatus {
            enabled: true,
            active: true,
            backend: "linux-nftables".into(),
            forwarding_detected: true,
            ..Default::default()
        };
        status.forwarding.enabled = true;
        let warnings = forwarded_device_rule_warnings(&rule, &status);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("management ports"))
        );
        rule.remote_ports.clear();
        rule.protocol = None;
        assert!(
            forwarded_device_rule_warnings(&rule, &status)
                .iter()
                .any(|warning| warning.contains("broad deny"))
        );
        let _ = forwarded_device_rule_preview(&rule, &status);

        let mut event = fw07_blocked_event("rule", "subject", None);
        event.source = "192.168.99.10".into();
        event.destination = "192.0.2.53".into();
        assert_eq!(
            forwarded_flow_device_address(&event),
            Some("192.168.99.10".into())
        );
        event.source = "invalid".into();
        assert_eq!(
            forwarded_flow_device_address(&event),
            Some("192.0.2.53".into())
        );
        event.destination = "invalid".into();
        assert!(forwarded_flow_device_address(&event).is_none());

        assert_eq!(
            tls_domain_scope_id("Example.COM bad-chars!"),
            "ui-domain-example-com-bad-chars-"
        );
        for index in 0..=4 {
            let _ = forwarded_device_form_expiry(index);
        }
    }

    #[test]
    fn cov05_firewall_identity_offer_and_async_edges() {
        #[cfg(target_os = "linux")]
        for args in [
            vec![],
            vec!["python3".to_string()],
            vec![
                "python3".to_string(),
                "-c".to_string(),
                "print(1)".to_string(),
            ],
            vec![
                "python3".to_string(),
                "-I".to_string(),
                "script.py".to_string(),
            ],
        ] {
            let _ = interpreter_script_argument(&args);
        }
        #[cfg(target_os = "linux")]
        {
            let tempdir = tempfile::tempdir().expect("cov05 temporary executable fixture");
            let file = tempdir.path().join("cov05-bin");
            std::fs::write(&file, b"cov05").expect("cov05 executable fixture writes");
            assert!(path_sha256(file.to_str().expect("utf8 path")).is_some());
            assert!(path_sha256("/definitely/missing/cov05").is_none());
        }

        let mut conn = crate::models::Connection {
            key: "cov05-offer".into(),
            app: "cov05-browser".into(),
            exe: "/usr/bin/cov05-browser".into(),
            pid: std::process::id(),
            proto: "tcp".into(),
            remote_ip: "192.0.2.53".into(),
            remote_port: 443,
            remote_host: "cov05.example".into(),
            ..Default::default()
        };
        let _ = reliable_ask_offer_identity(&conn);
        if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
            let expected = exe.to_string_lossy().into_owned();
            assert!(live_process_path_matches(std::process::id(), &expected));
        }
        assert!(!live_process_path_matches(0, "cov05"));

        let identity = AskProgramIdentity {
            program: "/usr/bin/cov05-browser".into(),
            program_sha256: Some("ABCDEF".into()),
            script: Some("/opt/cov05/script.py".into()),
            script_sha256: Some("123456".into()),
        };
        conn.exe = identity.program.clone();
        let offer = AskModeOffer {
            key: "cov05-offer-key".into(),
            conn,
            last_seen: 1,
            identity: Some(identity),
        };
        let mut rule = snm_core::FirewallRule {
            enabled: true,
            action: snm_core::RuleAction::Allow,
            direction: snm_core::RuleDirection::Outbound,
            program: Some("/usr/bin/cov05-browser".into()),
            program_sha256: Some("abcdef".into()),
            program_script: Some("/opt/cov05/script.py".into()),
            program_script_sha256: Some("123456".into()),
            remote_host: Some("192.0.2.0/24".into()),
            remote_ports: vec![snm_core::PortRange {
                start: 80,
                end: 443,
            }],
            protocol: Some("tcp".into()),
            group: "User rules".into(),
            ..Default::default()
        };
        let groups = HashSet::from(["User rules".to_string()]);
        assert!(enabled_allow_rule_covers_offer(&rule, &offer, &groups));
        rule.program_script_sha256 = Some("mismatch".into());
        assert!(!enabled_allow_rule_covers_offer(&rule, &offer, &groups));
        let generated = ask_offer_rule(&offer, &HashSet::from(["ask-offer-2a".to_string()]), 42);
        assert!(generated.id.starts_with("ask-offer-2a"));
        assert!(generated.program.is_some());

        let (tx, rx) = crossbeam_channel::unbounded();
        firewall_group_action_async(
            tx.clone(),
            || Ok::<snm_core::FirewallDaemonStatus, String>(Default::default()),
            "cov05 success".into(),
        );
        firewall_group_action_async(
            tx,
            || Err::<snm_core::FirewallDaemonStatus, String>("cov05 failure".into()),
            "unused".into(),
        );
        for _ in 0..4 {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
    }
}
