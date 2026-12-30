use super::host_match::host_matches_exact_or_dot_boundary;
use super::{AssistantTypeError, validate_lower_key};
use crate::catalog::CatalogBuildDateEvidence;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snm_core::{
    AdblockStatus, DaemonStatus, FeatureState, FirewallDaemonStatus, FirewallRule,
    ForwardedDeviceRuleExpiry, RuleAction, RuleDirection, RuleLifetime, RulePriority,
    TlsInspectionAction, TlsInspectionScopeKind, TlsInspectionStatus,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Display, Formatter, Write as _};
use std::sync::Arc;

pub type FactMap = BTreeMap<FactKey, FactValue>;

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);

impl From<i64> for UnixMillis {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FactKey(String);

impl FactKey {
    pub fn new(value: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let value = value.into();
        validate_lower_key(&value, "fact key", 128)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for FactKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum FactValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    TimestampUnixMs(i64),
    DurationMs(u64),
    TextList(Vec<String>),
    IntegerList(Vec<i64>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactSource {
    FirewallRules,
    FirewallStatus,
    AdblockStatus,
    AdblockRecentQueries,
    DaemonStatus,
    TlsInspectionStatus,
    DnsBypassConfig,
    ForwardedDeviceRules,
    Scorecard,
    ThreatIndicatorHits,
    NetworkInventory,
    DaemonAudit,
    /// Local normal-behaviour baseline rows loaded by the caller before fact
    /// collection. The collector itself never opens the database or files.
    Baseline,
    /// Read-only offline catalog domain-purpose tags copied onto scorecard
    /// items after scoring.
    CatalogPurpose,
    /// App-local protection/status transition history loaded by the caller.
    StatusHistory,
    /// Store B application/network history rows loaded by the caller.
    NetworkHistory,
    /// Store C exact UTC-day DNS and threat counters loaded by the caller.
    DailyCounters,
    /// Bounded in-memory rolling connection windows maintained by the collector.
    RollingWindows,
    /// Read-only offline catalog port metadata preloaded by the caller.
    CatalogPortMetadata,
    /// Read-only offline catalog DNS/process metadata preloaded by the caller.
    CatalogDnsMetadata,
    /// Bounded filesystem metadata checks performed on the review worker.
    ProgramFileMetadata,
    /// Local Scorecard feedback decisions and scoped marks loaded by the caller.
    ScorecardFeedback,
    /// Bounded live socket-table rows copied by the existing collector refresh.
    LiveConnections,
    /// Local reverse-DNS cache keys loaded read-only by the review worker.
    DnsCache,
    /// App-owned capture/database/data accounting evidence collected on the
    /// existing review worker without a new timer or thread.
    AppHealth,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub key: FactKey,
    pub value: FactValue,
    pub source: FactSource,
    pub observed_at: UnixMillis,
}

impl Fact {
    pub fn new(
        key: FactKey,
        value: FactValue,
        source: FactSource,
        observed_at: UnixMillis,
    ) -> Self {
        Self {
            key,
            value,
            source,
            observed_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactSnapshot {
    pub collected_at: UnixMillis,
    pub facts: Vec<Fact>,
    pub unavailable_sources: Vec<FactSource>,
}

impl FactSnapshot {
    pub fn new(
        collected_at: UnixMillis,
        facts: Vec<Fact>,
        unavailable_sources: Vec<FactSource>,
    ) -> Self {
        let mut facts = facts;
        facts.sort_by(|left, right| {
            left.key
                .cmp(&right.key)
                .then_with(|| left.source.cmp(&right.source))
                .then_with(|| left.value.cmp(&right.value))
                .then_with(|| left.observed_at.cmp(&right.observed_at))
        });
        facts.dedup();
        let mut unavailable_sources = unavailable_sources;
        unavailable_sources.sort_unstable();
        unavailable_sources.dedup();
        Self {
            collected_at,
            facts,
            unavailable_sources,
        }
    }
}

pub const MAX_FACT_TEXT_CHARS: usize = 256;
pub const MAX_COLLECTED_FIREWALL_RULES: usize = 1024;
pub const MAX_COLLECTED_RULE_GROUPS: usize = 128;
pub const MAX_COLLECTED_INBOUND_SERVICES: usize = 128;
pub const MAX_COLLECTED_BLOCKED_EVENTS: usize = 512;
pub const MAX_COLLECTED_FORWARDED_RULES: usize = 256;
pub const MAX_COLLECTED_FORWARDED_TALKERS: usize = 128;
pub const MAX_COLLECTED_DNS_BYPASS_EXCEPTIONS: usize = 64;
pub const MAX_COLLECTED_THREAT_INDICATOR_HITS: usize = 1024;
pub const MAX_COLLECTED_FORWARDED_OBSERVATIONS: usize = 256;
pub const MAX_COLLECTED_ADBLOCK_LISTS: usize = 256;
pub const MAX_COLLECTED_ADBLOCK_QUERIES: usize = snm_core::MAX_DNS_QUERY_LOG_ENTRIES;
pub const MAX_COLLECTED_DNS_CATALOG_APPS: usize = 128;
pub const MAX_DNS_CATALOG_EXPECTED_DOMAINS_PER_APP: usize = 64;
pub const MAX_COLLECTED_PERSONAL_LIST_LINES: usize = 1024;
pub const MAX_COLLECTED_SCORECARD_ITEMS: usize = 1000;
pub const MAX_COLLECTED_NETWORK_DEVICES: usize = snm_core::MAX_NETWORK_INVENTORY_DEVICES;
pub const MAX_COLLECTED_TLS_SCOPE_ENTRIES: usize = snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES;
pub const MAX_COLLECTED_TLS_FLOWS: usize = 256;
pub const MAX_COLLECTED_CATALOG_PORTS: usize = 128;
pub const MAX_CATALOG_PORTS_PER_RULE: usize = 32;
pub const MAX_COLLECTED_SCORECARD_ITEM_PORT_ROWS: usize = 2_048;
/// Live connection evidence is projected only for review evaluation. The
/// bound keeps worst-case fact memory bounded; truncation suppresses exact
/// count evaluators instead of treating partial rows as complete.
pub const MAX_COLLECTED_LIVE_CONNECTIONS: usize = 2_048;
pub const MAX_COLLECTED_NETWORK_ACTIVE_CONNECTIONS: usize = 2_048;
pub const MAX_COLLECTED_DEVICE_TRANSITIONS: usize = 500;
pub const MAX_COLLECTED_DNS_CACHE_IPS: usize = 5_000;

/// One deterministic live-connection review row. `exact_start_time_unix_ms`
/// is optional because the current socket table does not expose kernel socket
/// creation time; the UI wiring leaves it `None` rather than substituting the
/// monitor's first-observation timestamp.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveConnectionReviewRow {
    pub connection_key: String,
    pub app_key: String,
    pub app: String,
    pub exe: String,
    pub proto: String,
    pub destination: String,
    pub port: u16,
    pub exact_start_time_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveConnectionReviewBatch {
    pub connections: Vec<LiveConnectionReviewRow>,
    pub omitted_connection_count: usize,
}

/// The daemon has an audit table, but the current versioned IPC enum has no
/// read-only audit command or audit wire type. Collectors therefore always
/// mark [`FactSource::DaemonAudit`] unavailable instead of reading privileged
/// files directly or inventing a new polling path.
pub const DAEMON_AUDIT_IPC_AVAILABLE: bool = false;

/// Deterministic plain-text rendering of a typed fact value used by playbook
/// template substitution. Lists join with fixed separators and every scalar
/// uses its canonical lowercase/`Display` form, so the same fact snapshot
/// always produces the same card text bytes.
pub fn fact_value_text(value: &FactValue) -> String {
    match value {
        FactValue::Text(value) => value.clone(),
        FactValue::Integer(value) => value.to_string(),
        FactValue::Boolean(value) => value.to_string(),
        FactValue::TimestampUnixMs(value) => value.to_string(),
        FactValue::DurationMs(value) => value.to_string(),
        FactValue::TextList(values) => values.join(", "),
        FactValue::IntegerList(values) => {
            let mut output = String::new();
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                let _ = write!(output, "{value}");
            }
            output
        }
    }
}

/// Minute-precision UTC timestamp text used in approved card variables. The
/// format intentionally matches the existing golden sample shape
/// `2026-12-17 12:00` and is deterministic across platforms.
pub(crate) fn format_unix_ms_minutes(unix_ms: i64) -> String {
    let seconds = unix_ms.div_euclid(1000);
    let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|datetime| datetime.format(&format).ok())
        .unwrap_or_else(|| unix_ms.to_string())
}

/// Deterministically sanitizes an untrusted display string before it becomes
/// an assistant fact. ASCII/Unicode control characters are removed, all
/// whitespace is collapsed to single spaces, and very long values are clipped
/// by character count. The function is deliberately lossy for display text;
/// machine identifiers used for correlation are retained in separate exact
/// fields and must not be shown to users without their own UI escaping.
pub fn sanitize_fact_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len().min(MAX_FACT_TEXT_CHARS));
    let mut output_chars = 0_usize;
    let mut whitespace = false;
    let mut truncated = false;
    for character in value.trim().chars() {
        if character.is_control() {
            whitespace |= character.is_whitespace();
            continue;
        }
        if character.is_whitespace() {
            whitespace = true;
            continue;
        }
        let separator = usize::from(whitespace && !output.is_empty());
        if output_chars + separator + 1 > MAX_FACT_TEXT_CHARS {
            truncated = true;
            break;
        }
        if separator == 1 {
            output.push(' ');
            output_chars += 1;
        }
        whitespace = false;
        output.push(character);
        output_chars += 1;
    }
    if truncated {
        while output_chars + 3 > MAX_FACT_TEXT_CHARS {
            output.pop();
            output_chars = output_chars.saturating_sub(1);
        }
        output.push_str("...");
    }
    output
}

fn sanitize_optional(value: Option<&str>) -> String {
    value.map(sanitize_fact_text).unwrap_or_default()
}

fn sanitize_list(values: impl IntoIterator<Item = String>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| sanitize_fact_text(&value))
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn scope_token(collection: &str, identity: &str) -> String {
    let digest = Sha256::digest(
        [collection.as_bytes(), &[0], identity.as_bytes()]
            .concat()
            .as_slice(),
    );
    let mut token = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        let _ = write!(token, "{byte:02x}");
    }
    token
}

/// Builds the deterministic scoped key used for one field of one collected
/// entity. The scope token is a truncated SHA-256 digest of the collection
/// and stable identity; the exact identity is always emitted as a separate
/// fact so findings never need to reverse the hash. Truncation is a collision
/// mitigation measure, not a security boundary.
pub fn scoped_fact_key(
    collection: &str,
    identity: &str,
    field: &str,
) -> Result<FactKey, AssistantTypeError> {
    validate_lower_key(collection, "fact collection", 32)?;
    validate_lower_key(field, "fact field", 72)?;
    FactKey::new(format!(
        "{}.{}.{}",
        collection,
        scope_token(collection, identity),
        field
    ))
}

fn singleton_fact_key(collection: &str, field: &str) -> Result<FactKey, AssistantTypeError> {
    validate_lower_key(collection, "fact collection", 32)?;
    validate_lower_key(field, "fact field", 72)?;
    FactKey::new(format!("{collection}.status.{field}"))
}

fn push_fact(
    facts: &mut Vec<Fact>,
    key: Result<FactKey, AssistantTypeError>,
    value: FactValue,
    source: FactSource,
    observed_at: UnixMillis,
) {
    if let Ok(key) = key {
        facts.push(Fact::new(key, value, source, observed_at));
    }
}

fn push_singleton(
    facts: &mut Vec<Fact>,
    collection: &str,
    field: &str,
    value: FactValue,
    source: FactSource,
    observed_at: UnixMillis,
) {
    push_fact(
        facts,
        singleton_fact_key(collection, field),
        value,
        source,
        observed_at,
    );
}

fn push_scoped(
    facts: &mut Vec<Fact>,
    collection: &str,
    identity: &str,
    field: &str,
    value: FactValue,
    source: FactSource,
    observed_at: UnixMillis,
) {
    push_fact(
        facts,
        scoped_fact_key(collection, identity, field),
        value,
        source,
        observed_at,
    );
}

fn integer(value: u64) -> FactValue {
    FactValue::Integer(value.min(i64::MAX as u64) as i64)
}

fn integer_usize(value: usize) -> FactValue {
    integer(value.min(i64::MAX as usize) as u64)
}

fn signed_integer(value: i64) -> FactValue {
    FactValue::Integer(value)
}

fn boolean(value: bool) -> FactValue {
    FactValue::Boolean(value)
}

fn text(value: impl Into<String>) -> FactValue {
    FactValue::Text(value.into())
}

fn timestamp_ms(value: u64) -> FactValue {
    FactValue::TimestampUnixMs(value.min(i64::MAX as u64) as i64)
}

fn timestamp_seconds(value: i64) -> FactValue {
    FactValue::TimestampUnixMs(value.saturating_mul(1000))
}

fn port_ranges_text(ranges: &[snm_core::PortRange]) -> Vec<String> {
    ranges
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}-{}", range.start, range.end)
            }
        })
        .collect()
}

fn truncated_count(total: usize, retained: usize) -> FactValue {
    integer_usize(total.saturating_sub(retained))
}

#[derive(Clone, Debug, Default)]
pub struct CatalogPortMetadataBatch {
    /// One row per destination/rule port. `None` input means catalog evidence
    /// is unavailable; an empty map means an available catalog simply has no
    /// matching port row.
    pub rows: BTreeMap<u16, crate::catalog::CatalogPortMetadata>,
    /// Relevant ports not queried because the bounded review input was full.
    pub omitted_port_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogDnsAppMetadata {
    pub app_key: String,
    pub process_name: String,
    pub exe: String,
    pub display_name: String,
    pub catalog_matched: bool,
    pub catalog_entry_name: String,
    pub catalog_category: String,
    pub catalog_background_class: String,
    pub expected_domain_suffixes: Vec<String>,
    pub expected_domain_suffixes_truncated: bool,
}

#[derive(Clone, Debug)]
pub struct CatalogDnsMetadataBatch {
    /// One row per distinct canonical process-attributed application key in
    /// the bounded DNS query input. Rows exist both for catalog matches and
    /// proven non-matches; absence of a key means the bounded metadata input
    /// did not answer that lookup.
    pub apps: BTreeMap<String, CatalogDnsAppMetadata>,
    pub omitted_app_count: usize,
    /// Shared deterministic catalog domain-suffix index. It is reference data
    /// only and is never copied into per-query facts.
    pub lookalike_services: Arc<super::dns_detectors::DnsLookAlikeServiceIndex>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaptureHealthEvidence {
    /// Explicit terminal capture availability. `None` means startup or a
    /// permission prompt is still pending, so PB-H01 remains silent rather
    /// than guessing failure from a transient state.
    pub capture_available: Option<bool>,
    /// Some only when the live capture API actually reported kernel stats.
    pub kernel_dropped_packets: Option<u64>,
    pub interface_dropped_packets: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimestampEvidence {
    #[default]
    Missing,
    Present {
        timestamp_unix_ms: i64,
    },
    Unavailable,
}

/// Production evidence for the PB-H01..PB-H06 evaluator. The caller fills it
/// before fact projection; the collector itself never opens capture handles,
/// rebuilds catalogs, queries filesystems, or starts extra background work.
#[derive(Clone, Copy, Debug, Default)]
pub struct AppHealthReviewInput {
    pub capture: CaptureHealthEvidence,
    pub geoip_database_file: TimestampEvidence,
    pub catalog_build: Option<CatalogBuildDateEvidence>,
    pub assistant_used_bytes: Option<u64>,
    pub assistant_limit_bytes: Option<u64>,
    pub data_dir_free_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FactCollectorInput<'a> {
    pub firewall_status: Option<&'a FirewallDaemonStatus>,
    pub adblock_status: Option<&'a AdblockStatus>,
    pub daemon_status: Option<&'a DaemonStatus>,
    pub tls_status: Option<&'a TlsInspectionStatus>,
    pub scorecard_items: Option<&'a [crate::scorecard::ScoredItem]>,
    /// Baseline rows preloaded by the caller in bounded batches for exactly
    /// the application keys present in the scorecard batch. This reference is
    /// sibling post-scoring metadata; it is not copied into ItemContext.
    pub baseline_apps: Option<&'a HashMap<String, super::baseline::AssistantBaselineApp>>,
    pub network_inventory: Option<&'a crate::network::NetworkInventory>,
    /// Store A rows preloaded by the caller. The collector itself never opens
    /// SQLite or derives transitions; it only projects the bounded snapshot.
    pub status_history: Option<&'a super::status_history::StatusHistorySnapshot>,
    /// Store B rows preloaded by the caller for the scorecard batch.
    pub network_history: Option<&'a super::network_history::NetworkHistorySnapshot>,
    /// Store C UTC-day aggregate rows preloaded by the caller.
    pub daily_counters: Option<&'a super::daily_counters::DailyCounterSnapshot>,
    /// Bounded in-memory rolling-window snapshot captured by the caller.
    pub rolling_windows: Option<&'a super::rolling_windows::RollingWindowsSnapshot>,
    /// Offline catalog port rows relevant to this bounded review batch.
    pub catalog_port_metadata: Option<&'a CatalogPortMetadataBatch>,
    /// Offline catalog DNS/process metadata relevant to the bounded query log.
    pub catalog_dns_metadata: Option<&'a CatalogDnsMetadataBatch>,
    /// Exact item feedback labels plus their storage timestamps. The collector
    /// does not open SQLite itself; the review worker preloads this map.
    pub scorecard_feedback:
        Option<&'a HashMap<String, crate::scorecard::ScorecardFeedbackDecision>>,
    /// Scoped app/destination Scorecard marks preloaded by the review worker.
    pub scorecard_marks: Option<&'a [crate::scorecard::ScorecardMark]>,
    /// Bounded deterministic live-connection rows copied from the current
    /// socket table by the existing collector refresh. Exact kernel socket
    /// start times remain unavailable on the current platforms.
    pub live_connections: Option<&'a LiveConnectionReviewBatch>,
    /// Presence keys from the local reverse-DNS cache preloaded read-only by
    /// the caller. Values intentionally contain only addresses, not names.
    pub dns_cache_ips: Option<&'a BTreeSet<String>>,
    /// Monotonic process uptime supplied by the caller so tests are deterministic.
    pub app_uptime_ms: Option<u64>,
    /// App-health production evidence gathered by the existing review request.
    pub app_health: Option<&'a AppHealthReviewInput>,
}

impl FactCollectorInput<'_> {
    pub fn is_empty(&self) -> bool {
        self.firewall_status.is_none()
            && self.adblock_status.is_none()
            && self.daemon_status.is_none()
            && self.tls_status.is_none()
            && self.scorecard_items.is_none()
            && self.baseline_apps.is_none()
            && self.network_inventory.is_none()
            && self.status_history.is_none()
            && self.network_history.is_none()
            && self.daily_counters.is_none()
            && self.rolling_windows.is_none()
            && self.catalog_port_metadata.is_none()
            && self.catalog_dns_metadata.is_none()
            && self.scorecard_feedback.is_none()
            && self.scorecard_marks.is_none()
            && self.live_connections.is_none()
            && self.dns_cache_ips.is_none()
            && self.app_health.is_none()
    }
}

/// Collects a bounded, deterministic snapshot from references already held by
/// the application. This function performs no IPC, filesystem access, network
/// access, or daemon polling. Callers are responsible for invoking it on a
/// worker thread with data obtained by the existing refresh workers.
pub fn collect_facts(input: FactCollectorInput<'_>, collected_at: UnixMillis) -> FactSnapshot {
    let mut facts = Vec::new();
    let mut unavailable_sources = Vec::new();

    if let Some(status) = input.firewall_status {
        collect_firewall_status_facts(
            status,
            input.catalog_port_metadata,
            collected_at,
            &mut facts,
        );
    } else {
        unavailable_sources.extend([
            FactSource::FirewallRules,
            FactSource::FirewallStatus,
            FactSource::DnsBypassConfig,
            FactSource::ForwardedDeviceRules,
            FactSource::ThreatIndicatorHits,
        ]);
    }

    if let Some(metadata) = input.catalog_port_metadata {
        for (field, value) in [
            ("row_count", integer_usize(metadata.rows.len())),
            (
                "omitted_port_count",
                integer_usize(metadata.omitted_port_count),
            ),
        ] {
            push_singleton(
                &mut facts,
                "catalog_port",
                field,
                value,
                FactSource::CatalogPortMetadata,
                collected_at,
            );
        }
    } else {
        unavailable_sources.push(FactSource::CatalogPortMetadata);
    }

    if let Some(metadata) = input.catalog_dns_metadata {
        for (field, value) in [
            ("available", boolean(true)),
            ("app_row_count", integer_usize(metadata.apps.len())),
            (
                "omitted_app_count",
                integer_usize(metadata.omitted_app_count),
            ),
            (
                "lookalike_domain_count",
                integer_usize(metadata.lookalike_services.len()),
            ),
        ] {
            push_singleton(
                &mut facts,
                "catalog_dns",
                field,
                value,
                FactSource::CatalogDnsMetadata,
                collected_at,
            );
        }
    } else {
        unavailable_sources.push(FactSource::CatalogDnsMetadata);
    }

    if let Some(status) = input.adblock_status {
        collect_adblock_facts(status, input.catalog_dns_metadata, collected_at, &mut facts);
    } else {
        unavailable_sources.extend([FactSource::AdblockStatus, FactSource::AdblockRecentQueries]);
    }

    if let Some(status) = input.daemon_status {
        collect_daemon_status_facts(status, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::DaemonStatus);
    }

    if let Some(status) = input.tls_status {
        collect_tls_facts(status, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::TlsInspectionStatus);
    }

    if let Some(items) = input.scorecard_items {
        collect_scorecard_facts(
            items,
            input.baseline_apps,
            input.catalog_port_metadata,
            input.scorecard_feedback,
            input.scorecard_marks,
            collected_at,
            &mut facts,
        );
        if input.baseline_apps.is_none() {
            unavailable_sources.push(FactSource::Baseline);
        }
    } else {
        unavailable_sources.extend([
            FactSource::Scorecard,
            FactSource::Baseline,
            FactSource::CatalogPurpose,
            FactSource::ScorecardFeedback,
        ]);
    }

    if input.scorecard_items.is_some()
        && (input.scorecard_feedback.is_none() || input.scorecard_marks.is_none())
    {
        unavailable_sources.push(FactSource::ScorecardFeedback);
    }

    if let Some(inventory) = input.network_inventory {
        collect_network_inventory_facts(inventory, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::NetworkInventory);
    }

    if let Some(history) = input.status_history {
        collect_status_history_facts(
            history,
            input
                .app_uptime_ms
                .unwrap_or_else(super::status_history::process_uptime_ms),
            collected_at,
            &mut facts,
        );
    } else {
        unavailable_sources.push(FactSource::StatusHistory);
    }

    if let Some(history) = input.network_history {
        collect_network_history_facts(history, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::NetworkHistory);
    }

    if let Some(connections) = input.live_connections {
        collect_live_connection_facts(connections, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::LiveConnections);
    }

    if let Some(ips) = input.dns_cache_ips {
        collect_dns_cache_facts(ips, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::DnsCache);
    }

    if let Some(counters) = input.daily_counters {
        collect_daily_counter_facts(counters, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::DailyCounters);
    }

    if let Some(windows) = input.rolling_windows {
        collect_rolling_window_facts(windows, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::RollingWindows);
    }

    if let Some(app_health) = input.app_health {
        collect_app_health_facts(app_health, collected_at, &mut facts);
    } else {
        unavailable_sources.push(FactSource::AppHealth);
    }

    unavailable_sources.push(FactSource::DaemonAudit);
    FactSnapshot::new(collected_at, facts, unavailable_sources)
}

fn collect_app_health_facts(
    input: &AppHealthReviewInput,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    if let Some(capture_available) = input.capture.capture_available {
        push_singleton(
            facts,
            "app_health",
            "capture_available",
            boolean(capture_available),
            FactSource::AppHealth,
            observed_at,
        );
    }
    if let Some(dropped_packets) = input.capture.kernel_dropped_packets {
        push_singleton(
            facts,
            "app_health",
            "kernel_dropped_packets",
            integer(dropped_packets),
            FactSource::AppHealth,
            observed_at,
        );
    }
    if let Some(dropped_packets) = input.capture.interface_dropped_packets {
        push_singleton(
            facts,
            "app_health",
            "interface_dropped_packets",
            integer(dropped_packets),
            FactSource::AppHealth,
            observed_at,
        );
    }

    let geoip_state = match input.geoip_database_file {
        TimestampEvidence::Missing => "missing",
        TimestampEvidence::Present { .. } => "present",
        TimestampEvidence::Unavailable => "unavailable",
    };
    push_singleton(
        facts,
        "app_health",
        "geoip_file_state",
        text(geoip_state),
        FactSource::AppHealth,
        observed_at,
    );
    if let TimestampEvidence::Present { timestamp_unix_ms } = input.geoip_database_file {
        push_singleton(
            facts,
            "app_health",
            "geoip_file_timestamp",
            FactValue::TimestampUnixMs(timestamp_unix_ms),
            FactSource::AppHealth,
            observed_at,
        );
    }

    if let Some(catalog_build) = input.catalog_build {
        let (state, timestamp_unix_ms) = match catalog_build {
            CatalogBuildDateEvidence::Missing => ("missing", None),
            CatalogBuildDateEvidence::Unavailable => ("unavailable", None),
            CatalogBuildDateEvidence::Present { timestamp_unix_ms } => {
                ("present", Some(timestamp_unix_ms))
            }
        };
        push_singleton(
            facts,
            "app_health",
            "catalog_build_state",
            text(state),
            FactSource::AppHealth,
            observed_at,
        );
        if let Some(timestamp_unix_ms) = timestamp_unix_ms {
            push_singleton(
                facts,
                "app_health",
                "catalog_build_timestamp",
                FactValue::TimestampUnixMs(timestamp_unix_ms),
                FactSource::AppHealth,
                observed_at,
            );
        }
    }

    if let Some(used_bytes) = input.assistant_used_bytes {
        push_singleton(
            facts,
            "app_health",
            "assistant_used_bytes",
            integer(used_bytes),
            FactSource::AppHealth,
            observed_at,
        );
    }
    if let Some(limit_bytes) = input.assistant_limit_bytes {
        push_singleton(
            facts,
            "app_health",
            "assistant_limit_bytes",
            integer(limit_bytes),
            FactSource::AppHealth,
            observed_at,
        );
    }
    if let Some(free_bytes) = input.data_dir_free_bytes {
        push_singleton(
            facts,
            "app_health",
            "data_dir_free_bytes",
            integer(free_bytes),
            FactSource::AppHealth,
            observed_at,
        );
    }
}

fn rule_action_text(action: RuleAction) -> &'static str {
    match action {
        RuleAction::Allow => "allow",
        RuleAction::Block => "block",
        RuleAction::Reject => "reject",
        RuleAction::Prompt => "prompt",
    }
}

fn rule_direction_text(direction: RuleDirection) -> &'static str {
    match direction {
        RuleDirection::Outbound => "outbound",
        RuleDirection::Inbound => "inbound",
        RuleDirection::Both => "both",
    }
}

fn rule_priority_text(priority: RulePriority) -> &'static str {
    match priority {
        RulePriority::Normal => "normal",
        RulePriority::High => "high",
    }
}

fn rule_lifetime_text(lifetime: &RuleLifetime) -> String {
    match lifetime {
        RuleLifetime::Permanent => "permanent".into(),
        RuleLifetime::Once => "once".into(),
        RuleLifetime::UntilAppExits => "until_app_exits".into(),
        RuleLifetime::UntilReboot => "until_reboot".into(),
        RuleLifetime::Timed { seconds } => format!("timed:{seconds}"),
    }
}

fn forwarded_expiry_text(expiry: &ForwardedDeviceRuleExpiry) -> String {
    match expiry {
        ForwardedDeviceRuleExpiry::Never => "never".into(),
        ForwardedDeviceRuleExpiry::UntilReboot => "until_reboot".into(),
        ForwardedDeviceRuleExpiry::At { unix_ms } => format!("at:{unix_ms}"),
    }
}

fn collect_firewall_status_facts(
    status: &FirewallDaemonStatus,
    catalog_port_metadata: Option<&CatalogPortMetadataBatch>,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    for (field, value) in [
        ("enabled", boolean(status.enabled)),
        ("active", boolean(status.active)),
        ("backend", text(sanitize_fact_text(&status.backend))),
        (
            "input_policy",
            text(sanitize_fact_text(&status.input_policy)),
        ),
        ("mode", text(sanitize_fact_text(&status.mode))),
        ("rule_count", integer_usize(status.rule_count)),
        (
            "inbound_service_count",
            integer_usize(status.inbound_service_count),
        ),
        ("prompt_fail_open", boolean(status.prompt_fail_open)),
        (
            "prompt_timeout_seconds",
            integer(u64::from(status.prompt_timeout_seconds)),
        ),
        ("forwarding_detected", boolean(status.forwarding_detected)),
        ("forwarding_enabled", boolean(status.forwarding.enabled)),
        ("forwarding_policy", text(status.forwarding.policy.as_str())),
        (
            "forwarding_traffic_available",
            boolean(status.forwarding_traffic.available),
        ),
        (
            "forwarding_traffic_sample_pending",
            boolean(status.forwarding_traffic.sample_pending),
        ),
        (
            "forwarding_top_talker_set_full",
            boolean(status.forwarding_traffic.top_talker_set_full),
        ),
        (
            "forwarding_tracked_device_count",
            integer_usize(status.forwarding_traffic.tracked_devices),
        ),
        (
            "forwarding_top_talker_set_limit_per_family",
            integer_usize(status.forwarding_traffic.top_talker_set_limit_per_family),
        ),
        (
            "threat_firewall_enabled",
            boolean(status.threat_firewall_enabled),
        ),
        (
            "threat_firewall_active",
            boolean(status.threat_firewall_active),
        ),
        (
            "threat_firewall_indicators",
            integer_usize(status.threat_firewall_indicators),
        ),
        ("dns_bypass_enabled", boolean(status.dns_bypass_enabled)),
        ("dns_bypass_active", boolean(status.dns_bypass_active)),
        (
            "dns_bypass_exception_count",
            integer_usize(status.dns_bypass_exceptions),
        ),
        ("last_error", text(sanitize_fact_text(&status.last_error))),
        (
            "warnings",
            FactValue::TextList(sanitize_list(status.warnings.clone())),
        ),
    ] {
        push_singleton(
            facts,
            "firewall",
            field,
            value,
            FactSource::FirewallStatus,
            observed_at,
        );
    }

    for (field, value) in [
        ("config_enabled", boolean(status.dns_bypass.enabled)),
        (
            "config_block_public_doh",
            boolean(status.dns_bypass.block_public_doh),
        ),
        (
            "config_exception_count",
            integer_usize(status.dns_bypass.exceptions.len()),
        ),
    ] {
        push_singleton(
            facts,
            "dns_bypass",
            field,
            value,
            FactSource::DnsBypassConfig,
            observed_at,
        );
    }
    let exception_total = status.dns_bypass.exceptions.len();
    let exceptions = status
        .dns_bypass
        .exceptions
        .iter()
        .take(MAX_COLLECTED_DNS_BYPASS_EXCEPTIONS)
        .collect::<Vec<_>>();
    push_singleton(
        facts,
        "dns_bypass",
        "exception_rows_truncated",
        truncated_count(exception_total, exceptions.len()),
        FactSource::DnsBypassConfig,
        observed_at,
    );
    for exception in exceptions {
        for (field, value) in [
            ("destination", text(exception.clone())),
            ("display", text(sanitize_fact_text(exception))),
        ] {
            push_scoped(
                facts,
                "dns_bypass_exception",
                exception,
                field,
                value,
                FactSource::DnsBypassConfig,
                observed_at,
            );
        }
    }

    let precedence_positions = snm_core::ordered_firewall_rules(&status.rules)
        .into_iter()
        .enumerate()
        .map(|(index, rule)| (rule.id.as_str(), index))
        .collect::<BTreeMap<_, _>>();
    let mut rules = status.rules.iter().collect::<Vec<_>>();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    let rule_total = rules.len();
    rules.truncate(MAX_COLLECTED_FIREWALL_RULES);
    push_singleton(
        facts,
        "firewall",
        "rule_rows_truncated",
        truncated_count(rule_total, rules.len()),
        FactSource::FirewallRules,
        observed_at,
    );
    for rule in rules {
        collect_firewall_rule_facts(
            rule,
            precedence_positions.get(rule.id.as_str()).copied(),
            catalog_port_metadata,
            observed_at,
            facts,
        );
    }

    let mut groups = status.rule_groups.iter().collect::<Vec<_>>();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    let group_total = groups.len();
    groups.truncate(MAX_COLLECTED_RULE_GROUPS);
    push_singleton(
        facts,
        "firewall",
        "rule_group_rows_truncated",
        truncated_count(group_total, groups.len()),
        FactSource::FirewallRules,
        observed_at,
    );
    for group in groups {
        for (field, value) in [
            ("name", text(group.name.clone())),
            ("display", text(sanitize_fact_text(&group.name))),
            ("enabled", boolean(group.enabled)),
            ("built_in", boolean(group.built_in)),
            ("protected", boolean(group.protected)),
            ("note", text(sanitize_fact_text(&group.note))),
        ] {
            push_scoped(
                facts,
                "rule_group",
                &group.name,
                field,
                value,
                FactSource::FirewallRules,
                observed_at,
            );
        }
    }

    let mut services = status.inbound_services.iter().collect::<Vec<_>>();
    services.sort_by(|left, right| left.id.cmp(&right.id));
    let service_total = services.len();
    services.truncate(MAX_COLLECTED_INBOUND_SERVICES);
    push_singleton(
        facts,
        "firewall",
        "inbound_service_rows_truncated",
        truncated_count(service_total, services.len()),
        FactSource::FirewallStatus,
        observed_at,
    );
    for service in services {
        let source = match &service.source {
            snm_core::InboundSource::Anyone => "anyone".to_string(),
            snm_core::InboundSource::Lan => "lan".to_string(),
            snm_core::InboundSource::Cidr { cidr } => format!("cidr:{cidr}"),
        };
        for (field, value) in [
            ("id", text(service.id.clone())),
            ("display", text(sanitize_fact_text(&service.name))),
            ("enabled", boolean(service.enabled)),
            (
                "ports",
                FactValue::TextList(port_ranges_text(&service.ports)),
            ),
            ("protocol", text(service.protocol.clone())),
            ("source", text(source)),
            (
                "interface",
                text(sanitize_optional(service.interface.as_deref())),
            ),
        ] {
            push_scoped(
                facts,
                "inbound_service",
                &service.id,
                field,
                value,
                FactSource::FirewallStatus,
                observed_at,
            );
        }
    }

    let mut blocked = status.blocked.iter().collect::<Vec<_>>();
    blocked.sort_by(|left, right| {
        right
            .time_unix_ms
            .cmp(&left.time_unix_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    let blocked_total = blocked.len();
    blocked.truncate(MAX_COLLECTED_BLOCKED_EVENTS);
    push_singleton(
        facts,
        "firewall",
        "blocked_rows_truncated",
        truncated_count(blocked_total, blocked.len()),
        FactSource::FirewallStatus,
        observed_at,
    );
    for event in blocked {
        for (field, value) in [
            ("id", text(event.id.clone())),
            ("time", timestamp_ms(event.time_unix_ms)),
            (
                "process_display",
                text(sanitize_fact_text(&event.process_name)),
            ),
            ("pid", integer(event.pid.map_or(0, u64::from))),
            ("has_pid", boolean(event.pid.is_some())),
            (
                "process_path_present",
                boolean(
                    event
                        .process_path
                        .as_deref()
                        .is_some_and(|path| !path.is_empty()),
                ),
            ),
            ("source", text(event.source.clone())),
            (
                "source_port",
                integer(event.source_port.map_or(0, u64::from)),
            ),
            ("has_source_port", boolean(event.source_port.is_some())),
            ("destination", text(sanitize_fact_text(&event.destination))),
            (
                "destination_port",
                integer(event.destination_port.map_or(0, u64::from)),
            ),
            (
                "has_destination_port",
                boolean(event.destination_port.is_some()),
            ),
            ("protocol", text(event.protocol.clone())),
            ("direction", text(event.direction.clone())),
            ("rule_id", text(event.rule_id.clone().unwrap_or_default())),
            ("decision_kind", text(event.decision_kind.clone())),
            ("decision_subject", text(event.decision_subject.clone())),
            (
                "decision_rule_action",
                text(event.decision_rule_action.clone()),
            ),
            (
                "decision_rule_group",
                text(sanitize_fact_text(&event.decision_rule_group)),
            ),
            ("count", integer(u64::from(event.count))),
        ] {
            push_scoped(
                facts,
                "blocked_connection",
                &event.id,
                field,
                value,
                FactSource::FirewallStatus,
                observed_at,
            );
        }
    }

    let mut device_rules = status.forwarding.device_rules.iter().collect::<Vec<_>>();
    device_rules.sort_by(|left, right| left.id.cmp(&right.id));
    let device_rule_total = device_rules.len();
    device_rules.truncate(MAX_COLLECTED_FORWARDED_RULES);
    push_singleton(
        facts,
        "firewall",
        "forwarded_rule_rows_truncated",
        truncated_count(device_rule_total, device_rules.len()),
        FactSource::ForwardedDeviceRules,
        observed_at,
    );
    for rule in device_rules {
        for (field, value) in [
            ("id", text(rule.id.clone())),
            ("device_ref", text(rule.device_ref.clone())),
            ("display", text(sanitize_fact_text(&rule.label))),
            (
                "device_mac",
                text(rule.device_mac.clone().unwrap_or_default()),
            ),
            ("device_ips", FactValue::TextList(rule.device_ips.clone())),
            ("match_by", text(rule.match_by.as_str())),
            ("direction", text(rule.direction.as_str())),
            ("action", text(rule.action.as_str())),
            (
                "destination",
                text(rule.destination.clone().unwrap_or_default()),
            ),
            ("protocol", text(rule.protocol.clone().unwrap_or_default())),
            (
                "remote_ports",
                FactValue::TextList(port_ranges_text(&rule.remote_ports)),
            ),
            (
                "interface",
                text(rule.interface.clone().unwrap_or_default()),
            ),
            ("zone_id", text(rule.zone_id.clone().unwrap_or_default())),
            ("group", text(rule.group.clone())),
            ("expiry", text(forwarded_expiry_text(&rule.expiry))),
            ("enabled", boolean(rule.enabled)),
            ("created", timestamp_ms(rule.created_unix_ms)),
            ("note", text(sanitize_fact_text(&rule.note))),
            ("hit_count", integer(rule.hit_count)),
            ("last_hit", timestamp_ms(rule.last_hit_unix_ms)),
        ] {
            push_scoped(
                facts,
                "forwarded_device_rule",
                &rule.id,
                field,
                value,
                FactSource::ForwardedDeviceRules,
                observed_at,
            );
        }
    }

    let mut talkers = status
        .forwarding_traffic
        .top_talkers
        .iter()
        .collect::<Vec<_>>();
    talkers.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then_with(|| left.family.cmp(&right.family))
    });
    let talker_total = talkers.len();
    talkers.truncate(MAX_COLLECTED_FORWARDED_TALKERS);
    push_singleton(
        facts,
        "firewall",
        "forwarded_talker_rows_truncated",
        truncated_count(talker_total, talkers.len()),
        FactSource::FirewallStatus,
        observed_at,
    );
    for talker in talkers {
        let identity = format!("{}|{}", talker.family, talker.address);
        for (field, value) in [
            ("address", text(talker.address.clone())),
            ("family", text(talker.family.clone())),
            ("packets", integer(talker.packets)),
            ("bytes", integer(talker.bytes)),
            ("expires_seconds", integer(talker.expires_seconds)),
        ] {
            push_scoped(
                facts,
                "forwarded_talker",
                &identity,
                field,
                value,
                FactSource::FirewallStatus,
                observed_at,
            );
        }
    }

    let mut hits = status.threat_indicator_hits.iter().collect::<Vec<_>>();
    hits.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.value.cmp(&right.value))
    });
    let hit_total = hits.len();
    hits.truncate(MAX_COLLECTED_THREAT_INDICATOR_HITS);
    push_singleton(
        facts,
        "firewall",
        "threat_indicator_hit_rows_truncated",
        truncated_count(hit_total, hits.len()),
        FactSource::ThreatIndicatorHits,
        observed_at,
    );
    for hit in hits {
        let identity = format!("{}:{}", hit.kind, hit.value);
        for (field, value) in [
            ("kind", text(hit.kind.clone())),
            ("value", text(hit.value.clone())),
            ("count_since_previous_status", integer(hit.count)),
            ("last", timestamp_ms(hit.last_unix_ms)),
        ] {
            push_scoped(
                facts,
                "threat_indicator_hit",
                &identity,
                field,
                value,
                FactSource::ThreatIndicatorHits,
                observed_at,
            );
        }
    }

    let mut observations = status.new_forwarded_devices.iter().collect::<Vec<_>>();
    observations.sort_by(|left, right| {
        right
            .first_seen_unix_ms
            .cmp(&left.first_seen_unix_ms)
            .then_with(|| left.address.cmp(&right.address))
            .then_with(|| left.family.cmp(&right.family))
    });
    let observation_total = observations.len();
    observations.truncate(MAX_COLLECTED_FORWARDED_OBSERVATIONS);
    push_singleton(
        facts,
        "firewall",
        "forwarded_observation_rows_truncated",
        truncated_count(observation_total, observations.len()),
        FactSource::FirewallStatus,
        observed_at,
    );
    for device in observations {
        let identity = format!("{}|{}", device.family, device.address);
        for (field, value) in [
            ("address", text(device.address.clone())),
            ("family", text(device.family.clone())),
            ("first_seen", timestamp_ms(device.first_seen_unix_ms)),
        ] {
            push_scoped(
                facts,
                "forwarded_observation",
                &identity,
                field,
                value,
                FactSource::FirewallStatus,
                observed_at,
            );
        }
    }
}

fn normalized_port_ranges(ranges: &[snm_core::PortRange]) -> Vec<(u16, u16)> {
    let mut sorted = ranges
        .iter()
        .filter(|range| range.start <= range.end)
        .map(|range| (range.start, range.end))
        .collect::<Vec<_>>();
    sorted.sort_unstable();
    let mut normalized: Vec<(u16, u16)> = Vec::new();
    for (start, end) in sorted {
        match normalized.last_mut() {
            Some((_, current_end)) if u32::from(start) <= u32::from(*current_end) + 1 => {
                *current_end = (*current_end).max(end);
            }
            _ => normalized.push((start, end)),
        }
    }
    normalized
}

fn covered_port_count(ranges: &[snm_core::PortRange]) -> u64 {
    normalized_port_ranges(ranges)
        .into_iter()
        .map(|(start, end)| u64::from(end - start) + 1)
        .sum()
}

fn effective_rule_ports(rule: &FirewallRule) -> Vec<snm_core::PortRange> {
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port
        && !ports
            .iter()
            .any(|range| range.start == port && range.end == port)
    {
        ports.push(snm_core::PortRange::single(port));
    }
    ports
}

pub fn expanded_rule_ports(rule: &FirewallRule, maximum: usize) -> (Vec<u16>, bool) {
    let mut ports = Vec::new();
    let mut truncated = false;
    for (start, end) in normalized_port_ranges(&effective_rule_ports(rule)) {
        if ports.len() >= maximum {
            truncated = true;
            break;
        }
        let width = u64::from(end - start) + 1;
        let retain = width.min((maximum - ports.len()) as u64);
        for offset in 0..retain {
            ports.push(start.saturating_add(offset as u16));
        }
        if retain < width {
            truncated = true;
            break;
        }
    }
    (ports, truncated)
}

fn length_encoded_identity(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|part| format!("{}:{}", part.len(), part))
        .collect()
}

fn catalog_protocol_matches(row: &crate::catalog::CatalogPortMetadata, protocol: &str) -> bool {
    let protocol = protocol.trim().to_ascii_lowercase();
    protocol.is_empty() || protocol == "any" || row.supports_protocol(&protocol)
}

fn collect_firewall_rule_facts(
    rule: &FirewallRule,
    precedence_index: Option<usize>,
    catalog_port_metadata: Option<&CatalogPortMetadataBatch>,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    let effective_ports = effective_rule_ports(rule);
    let timed_seconds = match &rule.lifetime {
        RuleLifetime::Timed { seconds } => *seconds,
        _ => 0,
    };
    for (field, value) in [
        ("id", text(rule.id.clone())),
        ("display", text(sanitize_fact_text(&rule.id))),
        ("enabled", boolean(rule.enabled)),
        ("action", text(rule_action_text(rule.action))),
        ("direction", text(rule_direction_text(rule.direction))),
        ("program", text(rule.program.clone().unwrap_or_default())),
        ("has_program", boolean(rule.program.is_some())),
        (
            "program_display",
            text(sanitize_optional(rule.program.as_deref())),
        ),
        (
            "program_sha256",
            text(rule.program_sha256.clone().unwrap_or_default()),
        ),
        (
            "program_sha256_present",
            boolean(rule.program_sha256.is_some()),
        ),
        (
            "program_script",
            text(rule.program_script.clone().unwrap_or_default()),
        ),
        ("has_program_script", boolean(rule.program_script.is_some())),
        (
            "program_script_display",
            text(sanitize_optional(rule.program_script.as_deref())),
        ),
        (
            "program_script_sha256",
            text(rule.program_script_sha256.clone().unwrap_or_default()),
        ),
        (
            "program_script_sha256_present",
            boolean(rule.program_script_sha256.is_some()),
        ),
        (
            "remote_host",
            text(rule.remote_host.clone().unwrap_or_default()),
        ),
        ("has_remote_host", boolean(rule.remote_host.is_some())),
        (
            "remote_host_display",
            text(sanitize_optional(rule.remote_host.as_deref())),
        ),
        (
            "remote_port",
            integer(rule.remote_port.map_or(0, u64::from)),
        ),
        ("has_remote_port", boolean(rule.remote_port.is_some())),
        (
            "remote_ports",
            FactValue::TextList(port_ranges_text(&effective_ports)),
        ),
        (
            "remote_port_range_count",
            integer_usize(effective_ports.len()),
        ),
        (
            "remote_port_covered_count",
            integer(covered_port_count(&effective_ports)),
        ),
        ("protocol", text(rule.protocol.clone().unwrap_or_default())),
        ("has_protocol", boolean(rule.protocol.is_some())),
        ("user", text(rule.user.clone().unwrap_or_default())),
        ("has_user", boolean(rule.user.is_some())),
        (
            "interface",
            text(rule.interface.clone().unwrap_or_default()),
        ),
        ("has_interface", boolean(rule.interface.is_some())),
        ("lifetime", text(rule_lifetime_text(&rule.lifetime))),
        ("lifetime_seconds", integer(timed_seconds)),
        ("priority", text(rule_priority_text(rule.priority))),
        (
            "precedence_index",
            integer_usize(precedence_index.unwrap_or(usize::MAX)),
        ),
        ("has_precedence_index", boolean(precedence_index.is_some())),
        ("group", text(rule.group.clone())),
        ("group_display", text(sanitize_fact_text(&rule.group))),
        ("note", text(sanitize_fact_text(&rule.note))),
        ("created", timestamp_ms(rule.created_unix_ms)),
        ("hit_count", integer(rule.hit_count)),
        ("lifetime_hit_baseline", integer(rule.lifetime_hit_baseline)),
        ("last_hit", timestamp_ms(rule.last_hit_unix_ms)),
    ] {
        push_scoped(
            facts,
            "firewall_rule",
            &rule.id,
            field,
            value,
            FactSource::FirewallRules,
            observed_at,
        );
    }

    if let Some(batch) = catalog_port_metadata {
        let protocol = rule.protocol.clone().unwrap_or_default();
        let (ports, truncated) = expanded_rule_ports(rule, MAX_CATALOG_PORTS_PER_RULE);
        let mut first_service_name = String::new();
        let mut service_names = Vec::new();
        for port in &ports {
            let row = batch.rows.get(port);
            let protocol_matches = row.is_some_and(|row| catalog_protocol_matches(row, &protocol));
            if let Some(row) = row.filter(|_| protocol_matches)
                && first_service_name.is_empty()
            {
                first_service_name = row.purpose.clone();
            }
            if let Some(row) = row.filter(|_| protocol_matches)
                && !service_names.contains(&row.purpose)
            {
                service_names.push(row.purpose.clone());
            }
            let port_text = port.to_string();
            let identity = length_encoded_identity(&[&rule.id, &protocol, &port_text]);
            for (field, value) in [
                ("rule_id", text(rule.id.clone())),
                ("port", integer(u64::from(*port))),
                ("protocol", text(protocol.clone())),
                ("catalog_row_present", boolean(row.is_some())),
                ("catalog_protocol_matches", boolean(protocol_matches)),
                (
                    "service_name",
                    text(
                        row.filter(|_| protocol_matches)
                            .map_or("", |row| row.purpose.as_str()),
                    ),
                ),
                (
                    "catalog_cleartext",
                    boolean(row.is_some_and(|row| row.cleartext)),
                ),
                (
                    "catalog_usually_internal",
                    boolean(row.is_some_and(|row| row.usually_internal)),
                ),
            ] {
                push_scoped(
                    facts,
                    "firewall_rule_port",
                    &identity,
                    field,
                    value,
                    FactSource::CatalogPortMetadata,
                    observed_at,
                );
            }
        }
        for (field, value) in [
            ("service_name", text(first_service_name)),
            ("catalog_service_names", FactValue::TextList(service_names)),
            ("catalog_port_rows_limited", boolean(truncated)),
        ] {
            push_scoped(
                facts,
                "firewall_rule",
                &rule.id,
                field,
                value,
                FactSource::CatalogPortMetadata,
                observed_at,
            );
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QueryAggregateKey {
    domain: String,
    result: String,
    list_id: Option<u32>,
    pattern: String,
}

impl QueryAggregateKey {
    fn identity(&self) -> String {
        let list_id = self.list_id.map(|id| id.to_string()).unwrap_or_default();
        [
            self.domain.as_str(),
            self.result.as_str(),
            list_id.as_str(),
            self.pattern.as_str(),
        ]
        .iter()
        .map(|part| format!("{}:{}", part.len(), part))
        .collect()
    }
}

#[derive(Default)]
struct QueryAggregate {
    count: u64,
    count_last_hour: u64,
    count_last_24h: u64,
    first_seen_unix_ms: u64,
    last_seen_unix_ms: u64,
    query_types: BTreeSet<String>,
    client_process_names: BTreeSet<String>,
    client_exe_present: bool,
}

impl QueryAggregate {
    fn new(time_unix_ms: u64) -> Self {
        Self {
            first_seen_unix_ms: time_unix_ms,
            last_seen_unix_ms: time_unix_ms,
            ..Self::default()
        }
    }
}

fn unix_ms_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn push_exact_fact(
    facts: &mut Vec<Fact>,
    key: &str,
    value: FactValue,
    source: FactSource,
    observed_at: UnixMillis,
) {
    push_fact(facts, FactKey::new(key), value, source, observed_at);
}

fn collect_network_history_facts(
    history: &super::network_history::NetworkHistorySnapshot,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    if let Some(history_since_ms) = history.history_since_ms {
        push_exact_fact(
            facts,
            "history_since_ms",
            FactValue::TimestampUnixMs(history_since_ms),
            FactSource::NetworkHistory,
            observed_at,
        );
    }
    for app in history.apps.values() {
        let ports = history
            .ports_for_app(&app.app_key)
            .map(|row| i64::from(row.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        for (field, value) in [
            ("app_key", text(app.app_key.clone())),
            (
                "first_ever_seen_ms",
                FactValue::TimestampUnixMs(app.first_seen_ms),
            ),
            ("last_seen_ms", FactValue::TimestampUnixMs(app.last_seen_ms)),
            ("days_seen", signed_integer(app.days_seen)),
            ("ports_seen", FactValue::IntegerList(ports)),
        ] {
            push_scoped(
                facts,
                "network_app",
                &app.app_key,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
        if let Some(exe_mtime_ms) = app.exe_mtime_ms {
            push_scoped(
                facts,
                "network_app",
                &app.app_key,
                "install_or_update_ms",
                FactValue::TimestampUnixMs(exe_mtime_ms),
                FactSource::NetworkHistory,
                observed_at,
            );
        }
    }
    for row in history.ports.values() {
        let identity = format!("{}\0{}\0{}", row.app_key, row.proto, row.port);
        for (field, value) in [
            ("app_key", text(row.app_key.clone())),
            ("proto", text(row.proto.clone())),
            ("port", signed_integer(i64::from(row.port))),
            (
                "first_seen_ms",
                FactValue::TimestampUnixMs(row.first_seen_ms),
            ),
            ("last_seen_ms", FactValue::TimestampUnixMs(row.last_seen_ms)),
            ("count", integer(row.count)),
        ] {
            push_scoped(
                facts,
                "network_app_port",
                &identity,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
        if let Some(reuse) =
            history
                .port_reuse_observations
                .get(&(row.app_key.clone(), row.proto.clone(), row.port))
        {
            let prior_last_seen_ms = reuse.prior_last_seen_ms;
            let reuse_first_seen_ms = reuse.reused_first_seen_ms;
            for (field, value) in [
                (
                    "reuse_prior_last_seen_ms",
                    FactValue::TimestampUnixMs(prior_last_seen_ms),
                ),
                (
                    "reuse_first_seen_ms",
                    FactValue::TimestampUnixMs(reuse_first_seen_ms),
                ),
                (
                    "reuse_gap_ms",
                    FactValue::DurationMs(
                        reuse_first_seen_ms
                            .saturating_sub(prior_last_seen_ms)
                            .max(0) as u64,
                    ),
                ),
            ] {
                push_scoped(
                    facts,
                    "network_app_port",
                    &identity,
                    field,
                    value,
                    FactSource::NetworkHistory,
                    observed_at,
                );
            }
        }
    }
    for row in history.countries.values() {
        for (field, value) in [
            ("country", text(row.country.clone())),
            (
                "first_seen_ms",
                FactValue::TimestampUnixMs(row.first_seen_ms),
            ),
            ("last_seen_ms", FactValue::TimestampUnixMs(row.last_seen_ms)),
        ] {
            push_scoped(
                facts,
                "network_country",
                &row.country,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
    }
    for row in history.devices.values() {
        let ports = row
            .last_ports
            .split(',')
            .filter_map(|port| port.parse::<i64>().ok())
            .collect::<Vec<_>>();
        for (field, value) in [
            ("mac", text(row.mac.clone())),
            ("first_ip", text(row.first_ip.clone())),
            ("last_ip", text(row.last_ip.clone())),
            ("last_ports", FactValue::IntegerList(ports)),
            (
                "first_seen_ms",
                FactValue::TimestampUnixMs(row.first_seen_ms),
            ),
            ("last_seen_ms", FactValue::TimestampUnixMs(row.last_seen_ms)),
        ] {
            push_scoped(
                facts,
                "network_device_history",
                &row.mac,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
    }
    let active_rows = history.active_connections.len();
    for row in history
        .active_connections
        .iter()
        .take(MAX_COLLECTED_NETWORK_ACTIVE_CONNECTIONS)
    {
        for (field, value) in [
            ("connection_key", text(row.connection_key.clone())),
            (
                "first_observed_ms",
                FactValue::TimestampUnixMs(row.first_observed_ms),
            ),
            ("app_key", text(row.app_key.clone())),
            ("exe_path", text(row.exe_path.clone())),
            ("proto", text(row.proto.clone())),
            ("remote_ip", text(row.remote_ip.clone())),
            ("remote_port", signed_integer(i64::from(row.remote_port))),
            ("country", text(row.country.clone())),
        ] {
            push_scoped(
                facts,
                "network_active_connection",
                &row.connection_key,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
    }
    push_singleton(
        facts,
        "network_active_connection",
        "rows_truncated",
        integer(active_rows.saturating_sub(MAX_COLLECTED_NETWORK_ACTIVE_CONNECTIONS) as u64),
        FactSource::NetworkHistory,
        observed_at,
    );
    let mut transitions = history.device_transitions.values().collect::<Vec<_>>();
    transitions.sort_by(|left, right| left.mac.cmp(&right.mac));
    let transition_rows = transitions.len();
    for row in transitions
        .into_iter()
        .take(MAX_COLLECTED_DEVICE_TRANSITIONS)
    {
        for (field, value) in [
            ("mac", text(row.mac.clone())),
            ("previous_ip", text(row.previous_ip.clone())),
            ("current_ip", text(row.current_ip.clone())),
            (
                "previous_ports",
                FactValue::IntegerList(
                    row.previous_ports
                        .iter()
                        .map(|port| i64::from(*port))
                        .collect(),
                ),
            ),
            (
                "current_ports",
                FactValue::IntegerList(
                    row.current_ports
                        .iter()
                        .map(|port| i64::from(*port))
                        .collect(),
                ),
            ),
            ("observed_ms", FactValue::TimestampUnixMs(row.observed_ms)),
        ] {
            push_scoped(
                facts,
                "network_device_transition",
                &row.mac,
                field,
                value,
                FactSource::NetworkHistory,
                observed_at,
            );
        }
    }
    push_singleton(
        facts,
        "network_device_transition",
        "rows_truncated",
        integer(transition_rows.saturating_sub(MAX_COLLECTED_DEVICE_TRANSITIONS) as u64),
        FactSource::NetworkHistory,
        observed_at,
    );
}

fn collect_live_connection_facts(
    batch: &LiveConnectionReviewBatch,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    push_singleton(
        facts,
        "live_connection",
        "row_count",
        integer_usize(batch.connections.len()),
        FactSource::LiveConnections,
        observed_at,
    );
    push_singleton(
        facts,
        "live_connection",
        "omitted_connection_count",
        integer_usize(batch.omitted_connection_count),
        FactSource::LiveConnections,
        observed_at,
    );
    push_singleton(
        facts,
        "live_connection",
        "rows_truncated",
        integer_usize(
            batch
                .connections
                .len()
                .saturating_sub(MAX_COLLECTED_LIVE_CONNECTIONS),
        ),
        FactSource::LiveConnections,
        observed_at,
    );
    for row in batch
        .connections
        .iter()
        .take(MAX_COLLECTED_LIVE_CONNECTIONS)
    {
        for (field, value) in [
            ("connection_key", text(row.connection_key.clone())),
            ("app_key", text(row.app_key.clone())),
            ("app", text(sanitize_fact_text(&row.app))),
            ("exe", text(row.exe.clone())),
            ("proto", text(row.proto.clone())),
            ("destination", text(row.destination.clone())),
            ("port", signed_integer(i64::from(row.port))),
            (
                "start_time_known",
                boolean(row.exact_start_time_unix_ms.is_some()),
            ),
        ] {
            push_scoped(
                facts,
                "live_connection",
                &row.connection_key,
                field,
                value,
                FactSource::LiveConnections,
                observed_at,
            );
        }
        if let Some(start_ms) = row.exact_start_time_unix_ms {
            push_scoped(
                facts,
                "live_connection",
                &row.connection_key,
                "start_time_ms",
                FactValue::TimestampUnixMs(start_ms),
                FactSource::LiveConnections,
                observed_at,
            );
        }
    }
}

fn collect_dns_cache_facts(ips: &BTreeSet<String>, observed_at: UnixMillis, facts: &mut Vec<Fact>) {
    let retained = ips.len().min(MAX_COLLECTED_DNS_CACHE_IPS);
    push_singleton(
        facts,
        "dns_cache",
        "row_count",
        integer_usize(retained),
        FactSource::DnsCache,
        observed_at,
    );
    push_singleton(
        facts,
        "dns_cache",
        "rows_truncated",
        integer_usize(ips.len().saturating_sub(retained)),
        FactSource::DnsCache,
        observed_at,
    );
    for ip in ips.iter().take(MAX_COLLECTED_DNS_CACHE_IPS) {
        for (field, value) in [("ip", text(ip.clone())), ("present", boolean(true))] {
            push_scoped(
                facts,
                "dns_cache_entry",
                ip,
                field,
                value,
                FactSource::DnsCache,
                observed_at,
            );
        }
    }
}

fn collect_daily_counter_facts(
    counters: &super::daily_counters::DailyCounterSnapshot,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    if let Some(history_since_ms) = counters.history_since_ms {
        push_exact_fact(
            facts,
            "daily_counter_history_since_ms",
            FactValue::TimestampUnixMs(history_since_ms),
            FactSource::DailyCounters,
            observed_at,
        );
    }
    push_singleton(
        facts,
        "daily_counter",
        "domain_rows_truncated",
        integer(counters.domain_rows_truncated),
        FactSource::DailyCounters,
        observed_at,
    );
    push_singleton(
        facts,
        "daily_counter",
        "threat_rows_truncated",
        integer(counters.threat_rows_truncated),
        FactSource::DailyCounters,
        observed_at,
    );
    for row in &counters.domains {
        for (field, value) in [
            ("domain", text(row.domain.clone())),
            ("total_7d", integer(row.total_7d)),
            ("blocked_24h", integer(row.blocked_24h)),
            ("listed_7d", integer(row.listed_7d)),
        ] {
            push_scoped(
                facts,
                "daily_dns_domain",
                &row.domain,
                field,
                value,
                FactSource::DailyCounters,
                observed_at,
            );
        }
    }
    for row in &counters.threats {
        let identity = format!(
            "{}\0{}\0{}\0{}\0{}",
            row.direction, row.kind, row.list_name, row.subject, row.target
        );
        for (field, value) in [
            ("direction", text(row.direction.clone())),
            ("kind", text(row.kind.clone())),
            ("list_name", text(row.list_name.clone())),
            ("subject", text(row.subject.clone())),
            ("target", text(row.target.clone())),
            ("count_24h", integer(row.count_24h)),
            ("count_7d", integer(row.count_7d)),
        ] {
            push_scoped(
                facts,
                "daily_threat",
                &identity,
                field,
                value,
                FactSource::DailyCounters,
                observed_at,
            );
        }
    }
}

fn collect_status_history_facts(
    history: &super::status_history::StatusHistorySnapshot,
    app_uptime_ms: u64,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    use super::status_history::{StatusHistorySource, StatusHistoryState};
    use super::thresholds::{APP_STARTUP_GRACE_MS, RULE_EXPIRY_FACT_COLLECTION_WINDOW_MS};

    if let Some(since) = history.continuous_state_since(
        StatusHistorySource::FirewallEnabled,
        "",
        StatusHistoryState::Off,
    ) {
        push_exact_fact(
            facts,
            "status.firewall.off_since_ms",
            FactValue::TimestampUnixMs(since),
            FactSource::StatusHistory,
            observed_at,
        );
    }
    // There is deliberately no status.firewall.pause_end_ms fact: verification
    // found no firewall timed-pause model in the existing status/control path.
    if let Some(since) = history.continuous_state_since(
        StatusHistorySource::DaemonReachable,
        "",
        StatusHistoryState::Fail,
    ) {
        push_exact_fact(
            facts,
            "status.daemon.unreachable_since_ms",
            FactValue::TimestampUnixMs(since),
            FactSource::StatusHistory,
            observed_at,
        );
    }

    let expired = history.expired_rules_since(
        observed_at
            .0
            .saturating_sub(RULE_EXPIRY_FACT_COLLECTION_WINDOW_MS),
    );
    if !expired.is_empty() {
        push_exact_fact(
            facts,
            "status.rules.expired_recent",
            FactValue::TextList(expired.iter().map(|(id, _)| id.clone()).collect()),
            FactSource::StatusHistory,
            observed_at,
        );
        push_exact_fact(
            facts,
            "status.rules.expired_recent_ts_ms",
            FactValue::IntegerList(expired.iter().map(|(_, ts)| *ts).collect()),
            FactSource::StatusHistory,
            observed_at,
        );
    }

    let mut list_ids = history
        .rows()
        .iter()
        .filter(|row| row.source == StatusHistorySource::ListUpdate)
        .filter_map(|row| row.subject.parse::<u32>().ok())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    list_ids.truncate(MAX_COLLECTED_ADBLOCK_LISTS);
    for list_id in list_ids {
        let Some(state) = history.list_update_state(list_id) else {
            continue;
        };
        let prefix = format!("status.list.{list_id}");
        push_exact_fact(
            facts,
            &format!("{prefix}.consecutive_failures"),
            FactValue::Integer(state.countable_consecutive_failures),
            FactSource::StatusHistory,
            observed_at,
        );
        if let Some(last_failure_ms) = state.last_failure_ms {
            push_exact_fact(
                facts,
                &format!("{prefix}.last_failure_ms"),
                FactValue::TimestampUnixMs(last_failure_ms),
                FactSource::StatusHistory,
                observed_at,
            );
        }
        if let Some(reason) = state.last_failure_reason {
            push_exact_fact(
                facts,
                &format!("{prefix}.last_reason"),
                FactValue::Text(reason.as_str().to_string()),
                FactSource::StatusHistory,
                observed_at,
            );
        }
    }

    if let Some(row) = history.latest_integrity_check("app") {
        push_exact_fact(
            facts,
            "status.integrity_check.state",
            FactValue::Text(row.state.as_str().to_string()),
            FactSource::StatusHistory,
            observed_at,
        );
        push_exact_fact(
            facts,
            "status.integrity_check.checked_at_ms",
            FactValue::TimestampUnixMs(row.ts_ms),
            FactSource::StatusHistory,
            observed_at,
        );
    }

    push_exact_fact(
        facts,
        "status.app.startup_grace",
        FactValue::Boolean(app_uptime_ms < APP_STARTUP_GRACE_MS as u64),
        FactSource::StatusHistory,
        observed_at,
    );
    push_exact_fact(
        facts,
        "status.app.uptime_ms",
        FactValue::DurationMs(app_uptime_ms),
        FactSource::StatusHistory,
        observed_at,
    );
}

fn dns_query_event_app_key(entry: &snm_core::AdblockQueryLogEntry) -> String {
    let identity = entry
        .client_exe
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            entry
                .client_process_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    identity
        .map(super::mute::canonical_app_mute_key)
        .unwrap_or_default()
}

fn lookalike_catalog_domain(metadata: &CatalogDnsMetadataBatch, name: &str) -> Option<String> {
    let candidates = metadata.lookalike_services.potential_matches(name);
    super::dns_detectors::look_alike_service_match(
        name,
        &candidates,
        super::thresholds::DNS_LOOKALIKE_MIN_LABEL_CHARS,
    )
    .map(str::to_string)
}

fn collect_adblock_facts(
    status: &AdblockStatus,
    catalog_dns_metadata: Option<&CatalogDnsMetadataBatch>,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    for (field, value) in [
        ("enabled", boolean(status.enabled)),
        ("resolver_running", boolean(status.resolver_running)),
        ("paused_until", timestamp_ms(status.paused_until_unix_ms)),
        ("listen_port", integer(u64::from(status.listen_port))),
        (
            "bound_addresses",
            FactValue::TextList(status.bound_addresses.clone()),
        ),
        ("upstreams", FactValue::TextList(status.upstreams.clone())),
        ("query_log_mode", text(status.query_log_mode.clone())),
        (
            "encrypted_dns_enabled",
            boolean(status.encrypted_dns.enabled),
        ),
        (
            "encrypted_dns_active",
            boolean(status.encrypted_dns_status.active),
        ),
        (
            "encrypted_dns_last_server",
            text(sanitize_fact_text(&status.encrypted_dns_status.last_server)),
        ),
        (
            "encrypted_dns_failures_total",
            integer(status.encrypted_dns_status.encrypted_failures_total),
        ),
        (
            "encrypted_dns_last_error",
            text(sanitize_fact_text(&status.encrypted_dns_status.last_error)),
        ),
        (
            "upstream_errors_total",
            integer(status.stats.upstream_errors_total),
        ),
        ("queries_total", integer(status.stats.queries_total)),
        ("blocked_total", integer(status.stats.blocked_total)),
        (
            "last_error",
            text(sanitize_optional(status.last_error.as_deref())),
        ),
    ] {
        push_singleton(
            facts,
            "adblock",
            field,
            value,
            FactSource::AdblockStatus,
            observed_at,
        );
    }

    let mut lists = status.lists.iter().collect::<Vec<_>>();
    lists.sort_by_key(|list| list.list_id);
    let list_total = lists.len();
    lists.truncate(MAX_COLLECTED_ADBLOCK_LISTS);
    push_singleton(
        facts,
        "adblock",
        "list_rows_truncated",
        truncated_count(list_total, lists.len()),
        FactSource::AdblockStatus,
        observed_at,
    );
    for list in lists {
        let identity = list.list_id.to_string();
        for (field, value) in [
            ("list_id", integer(u64::from(list.list_id))),
            ("name", text(list.name.clone())),
            ("display", text(sanitize_fact_text(&list.name))),
            ("license", text(sanitize_fact_text(&list.license))),
            ("category", text(sanitize_fact_text(&list.category))),
            ("enabled", boolean(list.enabled)),
            ("url", text(list.url.clone().unwrap_or_default())),
            ("domain_rules", integer(u64::from(list.domain_rules))),
            ("network_rules", integer(u64::from(list.network_rules))),
            (
                "unsupported_lines",
                integer(u64::from(list.unsupported_lines)),
            ),
            ("updated", timestamp_ms(list.updated_unix_ms)),
        ] {
            push_scoped(
                facts,
                "adblock_list",
                &identity,
                field,
                value,
                FactSource::AdblockStatus,
                observed_at,
            );
        }
    }

    if let Some(metadata) = catalog_dns_metadata {
        for app in metadata.apps.values() {
            for (field, value) in [
                ("app_key", text(app.app_key.clone())),
                ("process_name", text(sanitize_fact_text(&app.process_name))),
                ("exe", text(app.exe.clone())),
                ("display", text(sanitize_fact_text(&app.display_name))),
                ("catalog_matched", boolean(app.catalog_matched)),
                ("catalog_entry_name", text(app.catalog_entry_name.clone())),
                ("catalog_category", text(app.catalog_category.clone())),
                (
                    "catalog_background_class",
                    text(app.catalog_background_class.clone()),
                ),
                (
                    "expected_domain_suffixes",
                    FactValue::TextList(app.expected_domain_suffixes.clone()),
                ),
                (
                    "expected_domain_suffixes_truncated",
                    boolean(app.expected_domain_suffixes_truncated),
                ),
            ] {
                push_scoped(
                    facts,
                    "dns_app_catalog",
                    &app.app_key,
                    field,
                    value,
                    FactSource::CatalogDnsMetadata,
                    observed_at,
                );
            }
        }
    }

    let hour_cutoff = observed_at.0.saturating_sub(60 * 60 * 1000);
    let day_cutoff = observed_at.0.saturating_sub(24 * 60 * 60 * 1000);
    let query_total = status.recent_queries.len();
    let mut query_entries = status.recent_queries.iter().collect::<Vec<_>>();
    query_entries.sort_by(|left, right| {
        right
            .time_unix_ms
            .cmp(&left.time_unix_ms)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.result.cmp(&right.result))
            .then_with(|| left.list_id.cmp(&right.list_id))
            .then_with(|| left.matched_pattern.cmp(&right.matched_pattern))
            .then_with(|| left.query_type.cmp(&right.query_type))
            .then_with(|| left.client_addr.cmp(&right.client_addr))
            .then_with(|| left.client_pid.cmp(&right.client_pid))
            .then_with(|| left.client_process_name.cmp(&right.client_process_name))
            .then_with(|| left.client_exe.cmp(&right.client_exe))
    });
    push_singleton(
        facts,
        "adblock",
        "recent_query_row_count",
        integer_usize(query_total),
        FactSource::AdblockRecentQueries,
        observed_at,
    );
    query_entries.truncate(MAX_COLLECTED_ADBLOCK_QUERIES);
    push_singleton(
        facts,
        "adblock",
        "recent_query_rows_truncated",
        truncated_count(query_total, query_entries.len()),
        FactSource::AdblockRecentQueries,
        observed_at,
    );
    let mut aggregates = BTreeMap::<QueryAggregateKey, QueryAggregate>::new();
    for entry in query_entries.iter().copied() {
        let domain = entry.name.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        let key = QueryAggregateKey {
            domain,
            result: entry.result.clone(),
            list_id: entry.list_id,
            pattern: entry.matched_pattern.clone().unwrap_or_default(),
        };
        let aggregate = aggregates
            .entry(key)
            .or_insert_with(|| QueryAggregate::new(entry.time_unix_ms));
        aggregate.count = aggregate.count.saturating_add(1);
        let time = unix_ms_i64(entry.time_unix_ms);
        if time >= hour_cutoff && time <= observed_at.0 {
            aggregate.count_last_hour = aggregate.count_last_hour.saturating_add(1);
        }
        if time >= day_cutoff && time <= observed_at.0 {
            aggregate.count_last_24h = aggregate.count_last_24h.saturating_add(1);
        }
        aggregate.first_seen_unix_ms = aggregate.first_seen_unix_ms.min(entry.time_unix_ms);
        aggregate.last_seen_unix_ms = aggregate.last_seen_unix_ms.max(entry.time_unix_ms);
        if !entry.query_type.trim().is_empty() {
            aggregate.query_types.insert(entry.query_type.clone());
        }
        if let Some(process) = entry.client_process_name.as_deref() {
            let process = sanitize_fact_text(process);
            if !process.is_empty() {
                aggregate.client_process_names.insert(process);
            }
        }
        aggregate.client_exe_present |= entry
            .client_exe
            .as_deref()
            .is_some_and(|exe| !exe.is_empty());
    }

    let aggregate_total = aggregates.len();
    let aggregate_rows = aggregates.into_iter().collect::<Vec<_>>();
    let retained = aggregate_rows.len().min(MAX_COLLECTED_ADBLOCK_QUERIES);
    push_singleton(
        facts,
        "adblock",
        "query_aggregate_rows_truncated",
        truncated_count(aggregate_total, retained),
        FactSource::AdblockRecentQueries,
        observed_at,
    );
    for (key, aggregate) in aggregate_rows
        .into_iter()
        .take(MAX_COLLECTED_ADBLOCK_QUERIES)
    {
        let identity = key.identity();
        for (field, value) in [
            ("domain", text(key.domain.clone())),
            ("domain_display", text(sanitize_fact_text(&key.domain))),
            ("result", text(key.result.clone())),
            ("list_id", integer(key.list_id.map_or(0, u64::from))),
            ("has_list_id", boolean(key.list_id.is_some())),
            ("matched_pattern", text(sanitize_fact_text(&key.pattern))),
            ("count", integer(aggregate.count)),
            ("count_last_hour", integer(aggregate.count_last_hour)),
            ("count_last_24h", integer(aggregate.count_last_24h)),
            ("first_seen", timestamp_ms(aggregate.first_seen_unix_ms)),
            ("last_seen", timestamp_ms(aggregate.last_seen_unix_ms)),
            (
                "query_types",
                FactValue::TextList(aggregate.query_types.iter().cloned().collect()),
            ),
            (
                "client_process_names",
                FactValue::TextList(aggregate.client_process_names.iter().cloned().collect()),
            ),
            ("client_exe_present", boolean(aggregate.client_exe_present)),
        ] {
            push_scoped(
                facts,
                "adblock_query",
                &identity,
                field,
                value,
                FactSource::AdblockRecentQueries,
                observed_at,
            );
        }
    }

    let mut lookalike_cache = BTreeMap::<String, Option<String>>::new();
    for (row_index, entry) in query_entries.iter().enumerate() {
        let identity = format!("{row_index:04}");
        let name = entry.name.trim().trim_end_matches('.');
        let app_key = dns_query_event_app_key(entry);
        let lookalike_checked = catalog_dns_metadata.is_some() && !app_key.is_empty();
        let lookalike = if lookalike_checked {
            let cache_key = name.to_ascii_lowercase();
            lookalike_cache
                .entry(cache_key)
                .or_insert_with(|| {
                    catalog_dns_metadata
                        .filter(|_| !name.is_empty())
                        .and_then(|metadata| lookalike_catalog_domain(metadata, name))
                })
                .clone()
        } else {
            None
        };
        for (field, value) in [
            ("row_index", integer_usize(row_index)),
            ("timestamp", timestamp_ms(entry.time_unix_ms)),
            ("name", text(name.to_string())),
            ("name_display", text(sanitize_fact_text(name))),
            ("query_type", text(entry.query_type.trim().to_string())),
            ("result", text(entry.result.trim().to_string())),
            ("app_key", text(app_key.clone())),
            ("attributed", boolean(!app_key.is_empty())),
        ] {
            push_scoped(
                facts,
                "adblock_query_event",
                &identity,
                field,
                value,
                FactSource::AdblockRecentQueries,
                observed_at,
            );
        }
        for (field, value) in [
            ("lookalike_catalog_checked", boolean(lookalike_checked)),
            (
                "lookalike_catalog_domain",
                text(lookalike.unwrap_or_default()),
            ),
        ] {
            push_scoped(
                facts,
                "adblock_query_event",
                &identity,
                field,
                value,
                FactSource::CatalogDnsMetadata,
                observed_at,
            );
        }
    }

    collect_personal_list_facts(
        "adblock_allow_entry",
        "allow_entry_rows_truncated",
        &status.personal_allow_content,
        observed_at,
        facts,
    );
    collect_personal_list_facts(
        "adblock_block_entry",
        "block_entry_rows_truncated",
        &status.personal_block_content,
        observed_at,
        facts,
    );
}

fn collect_personal_list_facts(
    collection: &str,
    truncated_field: &str,
    content: &str,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    let mut rows = content
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            (!line.is_empty() && !line.starts_with('!') && !line.starts_with('#'))
                .then_some((index + 1, line.to_string()))
        })
        .collect::<Vec<_>>();
    let total = rows.len();
    rows.truncate(MAX_COLLECTED_PERSONAL_LIST_LINES);
    push_singleton(
        facts,
        "adblock",
        truncated_field,
        truncated_count(total, rows.len()),
        FactSource::AdblockStatus,
        observed_at,
    );
    for (line_number, line) in rows {
        let identity = format!("{line_number}:{line}");
        for (field, value) in [
            ("line_number", integer_usize(line_number)),
            ("raw", text(line.clone())),
            ("raw_display", text(sanitize_fact_text(&line))),
            ("normalized", text(line.to_ascii_lowercase())),
        ] {
            push_scoped(
                facts,
                collection,
                &identity,
                field,
                value,
                FactSource::AdblockStatus,
                observed_at,
            );
        }
    }
}

fn collect_daemon_status_facts(
    status: &DaemonStatus,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    for (field, value) in [
        (
            "protocol_version",
            integer(u64::from(status.protocol_version)),
        ),
        (
            "daemon_version",
            text(sanitize_fact_text(&status.daemon_version)),
        ),
        ("started", timestamp_ms(status.started_unix_ms)),
        ("uptime_seconds", integer(status.uptime_seconds)),
        ("protection", text(status.protection.label())),
        (
            "protection_detail",
            text(sanitize_fact_text(feature_state_detail(&status.protection))),
        ),
        ("dns_state", text(status.dns.state.label())),
        ("dns_detail", text(sanitize_fact_text(&status.dns.detail))),
        ("firewall_state", text(status.firewall.state.label())),
        (
            "firewall_detail",
            text(sanitize_fact_text(&status.firewall.detail)),
        ),
        ("pid", integer(u64::from(status.pid))),
    ] {
        push_singleton(
            facts,
            "daemon",
            field,
            value,
            FactSource::DaemonStatus,
            observed_at,
        );
    }
}

fn tls_action_text(action: TlsInspectionAction) -> &'static str {
    match action {
        TlsInspectionAction::Inspect => "inspect",
        TlsInspectionAction::PassThrough => "pass_through",
        TlsInspectionAction::Block => "block",
    }
}

fn tls_scope_kind_text(kind: TlsInspectionScopeKind) -> &'static str {
    match kind {
        TlsInspectionScopeKind::Domain => "domain",
        TlsInspectionScopeKind::Application => "application",
    }
}

fn collect_tls_facts(status: &TlsInspectionStatus, observed_at: UnixMillis, facts: &mut Vec<Fact>) {
    let never_intercept = status.config.effective_never_intercept();
    for (field, value) in [
        ("enabled", boolean(status.enabled)),
        (
            "implementation_available",
            boolean(status.implementation_available),
        ),
        ("proxy_running", boolean(status.proxy_running)),
        ("transparent_active", boolean(status.transparent_active)),
        ("forwarded_active", boolean(status.forwarded_active)),
        ("ca_present", boolean(status.ca_present)),
        ("ca_created", timestamp_ms(status.ca_created_unix_ms)),
        ("ca_expires", timestamp_ms(status.ca_expires_unix_ms)),
        (
            "ca_days_remaining",
            signed_integer(status.ca_days_remaining),
        ),
        (
            "active_inspected_connections",
            integer(u64::from(status.active_inspected_connections)),
        ),
        ("inspected_total", integer(status.inspected_total)),
        ("passed_through_total", integer(status.passed_through_total)),
        ("blocked_total", integer(status.blocked_total)),
        (
            "never_intercept_total",
            integer(status.never_intercept_total),
        ),
        ("last_error", text(sanitize_fact_text(&status.last_error))),
        (
            "effective_never_intercept",
            FactValue::TextList(never_intercept),
        ),
    ] {
        push_singleton(
            facts,
            "tls",
            field,
            value,
            FactSource::TlsInspectionStatus,
            observed_at,
        );
    }

    let mut scopes = status.config.scope.iter().collect::<Vec<_>>();
    scopes.sort_by(|left, right| left.id.cmp(&right.id));
    let scope_total = scopes.len();
    scopes.truncate(MAX_COLLECTED_TLS_SCOPE_ENTRIES);
    push_singleton(
        facts,
        "tls",
        "scope_rows_truncated",
        truncated_count(scope_total, scopes.len()),
        FactSource::TlsInspectionStatus,
        observed_at,
    );
    for scope in scopes {
        for (field, value) in [
            ("id", text(scope.id.clone())),
            ("enabled", boolean(scope.enabled)),
            ("kind", text(tls_scope_kind_text(scope.kind))),
            ("action", text(tls_action_text(scope.action))),
            ("value", text(scope.value.clone())),
            ("value_display", text(sanitize_fact_text(&scope.value))),
            ("ports", FactValue::TextList(port_ranges_text(&scope.ports))),
            ("note", text(sanitize_fact_text(&scope.note))),
        ] {
            push_scoped(
                facts,
                "tls_scope",
                &scope.id,
                field,
                value,
                FactSource::TlsInspectionStatus,
                observed_at,
            );
        }
    }

    let mut flows = status.recent_flows.iter().collect::<Vec<_>>();
    flows.sort_by(|left, right| {
        right
            .time_unix_ms
            .cmp(&left.time_unix_ms)
            .then_with(|| left.remote.cmp(&right.remote))
            .then_with(|| left.host.cmp(&right.host))
            .then_with(|| left.port.cmp(&right.port))
            .then_with(|| left.state.cmp(&right.state))
            .then_with(|| left.detail.cmp(&right.detail))
    });
    let flow_total = flows.len();
    flows.truncate(MAX_COLLECTED_TLS_FLOWS);
    push_singleton(
        facts,
        "tls",
        "flow_rows_truncated",
        truncated_count(flow_total, flows.len()),
        FactSource::TlsInspectionStatus,
        observed_at,
    );
    for flow in flows {
        let identity = format!(
            "{}|{}|{}|{}|{}",
            flow.time_unix_ms, flow.remote, flow.host, flow.port, flow.state
        );
        for (field, value) in [
            ("remote", text(flow.remote.clone())),
            ("host", text(flow.host.clone())),
            ("host_display", text(sanitize_fact_text(&flow.host))),
            ("port", integer(u64::from(flow.port))),
            ("state", text(flow.state.clone())),
            ("detail", text(sanitize_fact_text(&flow.detail))),
            ("time", timestamp_ms(flow.time_unix_ms)),
        ] {
            push_scoped(
                facts,
                "tls_flow",
                &identity,
                field,
                value,
                FactSource::TlsInspectionStatus,
                observed_at,
            );
        }
    }
}

fn score_band_text(band: crate::scorecard::ScoreBand) -> &'static str {
    match band {
        crate::scorecard::ScoreBand::Low => "low",
        crate::scorecard::ScoreBand::Review => "review",
        crate::scorecard::ScoreBand::HighAttention => "high_attention",
    }
}

fn looks_fine_evidence(
    item: &crate::scorecard::ScoredItem,
    feedback: &HashMap<String, crate::scorecard::ScorecardFeedbackDecision>,
    marks: &[crate::scorecard::ScorecardMark],
    now_unix: i64,
) -> Option<(i64, &'static str)> {
    if item.decision != 0 {
        return None;
    }
    match item.decision_source {
        Some(crate::scorecard::ScorecardFeedbackSource::Item) => feedback
            .get(&item.item_key)
            .filter(|decision| decision.label == 0)
            .map(|decision| (decision.ts, "item")),
        Some(crate::scorecard::ScorecardFeedbackSource::App) => marks
            .iter()
            .filter(|mark| {
                mark.scope == crate::scorecard::ScorecardMarkScope::App
                    && mark.key == item.app_key
                    && mark.decision == 0
                    && mark.is_active(now_unix)
            })
            .map(|mark| mark.created_at)
            .max()
            .map(|ts| (ts, "app")),
        Some(crate::scorecard::ScorecardFeedbackSource::Destination) => marks
            .iter()
            .filter(|mark| {
                mark.scope == crate::scorecard::ScorecardMarkScope::Destination
                    && mark.key == item.host_key
                    && mark.decision == 0
                    && mark.is_active(now_unix)
            })
            .map(|mark| mark.created_at)
            .max()
            .map(|ts| (ts, "destination")),
        None => None,
    }
}

fn collect_scorecard_facts(
    items: &[crate::scorecard::ScoredItem],
    baseline_apps: Option<&HashMap<String, super::baseline::AssistantBaselineApp>>,
    catalog_port_metadata: Option<&CatalogPortMetadataBatch>,
    scorecard_feedback: Option<&HashMap<String, crate::scorecard::ScorecardFeedbackDecision>>,
    scorecard_marks: Option<&[crate::scorecard::ScorecardMark]>,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    let mut factor_rows = crate::scorecard::FACTORS.iter().collect::<Vec<_>>();
    factor_rows.sort_by(|left, right| left.id.cmp(right.id));
    for factor in factor_rows {
        for (field, value) in [
            ("id", text(factor.id)),
            ("title", text(sanitize_fact_text(factor.title))),
        ] {
            push_scoped(
                facts,
                "scorecard_factor",
                factor.id,
                field,
                value,
                FactSource::Scorecard,
                observed_at,
            );
        }
    }

    let mut rows = items.iter().collect::<Vec<_>>();
    rows.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    let total = rows.len();
    rows.truncate(MAX_COLLECTED_SCORECARD_ITEMS);
    push_singleton(
        facts,
        "scorecard",
        "item_rows_truncated",
        truncated_count(total, rows.len()),
        FactSource::Scorecard,
        observed_at,
    );
    let mut item_port_rows_total = 0_usize;
    let mut item_port_rows_emitted = 0_usize;
    for item in rows {
        let active_factor_ids = item
            .result
            .hits
            .iter()
            .map(|hit| hit.id.to_string())
            .collect::<Vec<_>>();
        let inactive_factor_ids = item
            .result
            .not_checked
            .iter()
            .map(|hit| hit.id.to_string())
            .collect::<Vec<_>>();
        let band = score_band_text(item.result.band);
        for (field, value) in [
            ("item_key", text(item.item_key.clone())),
            ("app_key", text(item.app_key.clone())),
            ("host_key", text(item.host_key.clone())),
            ("app_display", text(sanitize_fact_text(&item.app_name))),
            (
                "destination_display",
                text(sanitize_fact_text(&item.destination)),
            ),
            ("exe", text(item.exe.clone())),
            ("remote_ip", text(item.remote_ip.clone())),
            ("proto", text(item.proto.clone())),
            (
                "ports",
                FactValue::IntegerList(item.ports.iter().map(|port| i64::from(*port)).collect()),
            ),
            ("country", text(item.country.clone())),
            ("asn", text(sanitize_fact_text(&item.asn))),
            ("service", text(sanitize_fact_text(&item.service))),
            (
                "catalog_category",
                text(sanitize_fact_text(&item.catalog_category)),
            ),
            (
                "catalog_entry_name",
                text(sanitize_fact_text(&item.catalog_entry_name)),
            ),
            (
                "catalog_expected_domain_suffixes",
                FactValue::TextList(sanitize_list(
                    item.catalog_expected_domain_suffixes
                        .iter()
                        .map(|suffix| suffix.to_ascii_lowercase()),
                )),
            ),
            (
                "catalog_linked_service_domain_matches_destination",
                FactValue::Boolean(
                    item.catalog_linked_service_domain_suffixes
                        .iter()
                        .any(|suffix| host_matches_exact_or_dot_boundary(&item.host_key, suffix)),
                ),
            ),
            (
                "catalog_protected_path",
                FactValue::Boolean(item.catalog_protected_path),
            ),
            (
                "catalog_file_name_match",
                FactValue::Boolean(item.catalog_file_name_match),
            ),
            (
                "catalog_dual_use",
                FactValue::Boolean(item.catalog_dual_use),
            ),
            (
                "catalog_install_folders",
                FactValue::TextList(sanitize_list(item.catalog_install_folders.clone())),
            ),
            (
                "catalog_location_hint_count",
                integer_usize(item.catalog_location_hint_count),
            ),
            (
                "catalog_unresolved_location_hint_count",
                integer_usize(item.catalog_unresolved_location_hint_count),
            ),
            (
                "catalog_background_class",
                text(sanitize_fact_text(&item.catalog_background_class)),
            ),
            ("active_now", FactValue::Boolean(item.active_now)),
            (
                "active_leaves_computer",
                FactValue::Boolean(item.active_leaves_computer),
            ),
            (
                "active_outbound_initiation_observed",
                FactValue::Boolean(item.active_outbound_initiation_observed),
            ),
            ("is_local", FactValue::Boolean(item.is_local)),
            ("first_seen", timestamp_seconds(item.first_seen)),
            ("last_seen", timestamp_seconds(item.last_seen)),
            (
                "rule_score",
                signed_integer(i64::from(item.result.rule_score)),
            ),
            (
                "attention_score",
                signed_integer(i64::from(item.result.attention_score)),
            ),
            ("band", text(band)),
            (
                "main_factor_id",
                text(
                    item.result
                        .hits
                        .first()
                        .map(|hit| hit.id)
                        .unwrap_or_default(),
                ),
            ),
            (
                "main_factor_points",
                signed_integer(
                    item.result
                        .hits
                        .first()
                        .map_or(0, |hit| i64::from(hit.points)),
                ),
            ),
            ("main_reason", text(sanitize_fact_text(&item.main_reason()))),
            ("active_factor_ids", FactValue::TextList(active_factor_ids)),
            (
                "inactive_factor_ids",
                FactValue::TextList(inactive_factor_ids),
            ),
            ("decision", signed_integer(i64::from(item.decision))),
            (
                "learning_status",
                text(sanitize_fact_text(&item.learning_status)),
            ),
            ("suggestion", text(sanitize_fact_text(&item.suggestion))),
        ] {
            push_scoped(
                facts,
                "scorecard_item",
                &item.item_key,
                field,
                value,
                FactSource::Scorecard,
                observed_at,
            );
        }
        if let (Some(feedback), Some(marks)) = (scorecard_feedback, scorecard_marks) {
            let evidence =
                looks_fine_evidence(item, feedback, marks, observed_at.0.div_euclid(1000));
            for (field, value) in [
                (
                    "looks_fine_effective",
                    FactValue::Boolean(evidence.is_some()),
                ),
                (
                    "looks_fine_source",
                    text(evidence.map(|(_, source)| source).unwrap_or("")),
                ),
            ] {
                push_scoped(
                    facts,
                    "scorecard_item",
                    &item.item_key,
                    field,
                    value,
                    FactSource::ScorecardFeedback,
                    observed_at,
                );
            }
            if let Some((ts, _)) = evidence {
                push_scoped(
                    facts,
                    "scorecard_item",
                    &item.item_key,
                    "looks_fine_ts",
                    timestamp_seconds(ts),
                    FactSource::ScorecardFeedback,
                    observed_at,
                );
            }
        }
        push_scoped(
            facts,
            "scorecard_item",
            &item.item_key,
            "catalog_domain_purpose_tags",
            FactValue::TextList(sanitize_list(
                item.catalog_domain_purpose_tags
                    .iter()
                    .map(|tag| format!("{}@{}", tag.purpose, tag.domain_suffix)),
            )),
            FactSource::CatalogPurpose,
            observed_at,
        );
        for point in &item.history {
            let day_start_ms = point.day.saturating_mul(24 * 60 * 60 * 1000);
            let day_end_ms = day_start_ms.saturating_add(24 * 60 * 60 * 1000 - 1);
            let day_text = point.day.to_string();
            let identity = length_encoded_identity(&[&item.item_key, &day_text]);
            for (field, value) in [
                ("item_key", text(item.item_key.clone())),
                ("day", signed_integer(point.day)),
                ("score", signed_integer(i64::from(point.score))),
                ("band", text(score_band_text(point.band))),
                ("day_start", FactValue::TimestampUnixMs(day_start_ms)),
                ("day_end", FactValue::TimestampUnixMs(day_end_ms)),
                ("timestamp_precision", text("utc_day")),
            ] {
                push_scoped(
                    facts,
                    "scorecard_score_history",
                    &identity,
                    field,
                    value,
                    FactSource::Scorecard,
                    observed_at,
                );
            }
        }

        if let Some(batch) = catalog_port_metadata {
            let item_protocol = item.proto.trim().to_ascii_lowercase();
            let ports = item.ports.iter().copied().collect::<BTreeSet<_>>();
            item_port_rows_total += ports.len();
            for port in ports {
                if item_port_rows_emitted >= MAX_COLLECTED_SCORECARD_ITEM_PORT_ROWS {
                    break;
                }
                item_port_rows_emitted += 1;
                let row = batch.rows.get(&port);
                let protocol_matches = !item_protocol.is_empty()
                    && row.is_some_and(|row| row.supports_protocol(&item_protocol));
                let port_text = port.to_string();
                let identity = length_encoded_identity(&[&item.item_key, &item.proto, &port_text]);
                let updater_class = item.catalog_category.eq_ignore_ascii_case("update")
                    || item
                        .catalog_background_class
                        .eq_ignore_ascii_case("updater");
                for (field, value) in [
                    ("item_key", text(item.item_key.clone())),
                    ("app_key", text(item.app_key.clone())),
                    ("host_key", text(item.host_key.clone())),
                    ("app_display", text(sanitize_fact_text(&item.app_name))),
                    (
                        "destination_display",
                        text(sanitize_fact_text(&item.destination)),
                    ),
                    ("exe", text(item.exe.clone())),
                    ("remote_ip", text(item.remote_ip.clone())),
                    ("protocol", text(item.proto.clone())),
                    ("port", integer(u64::from(port))),
                    ("active_now", boolean(item.active_now)),
                    (
                        "active_leaves_computer",
                        boolean(item.active_leaves_computer),
                    ),
                    ("is_local", boolean(item.is_local)),
                    ("last_seen", timestamp_seconds(item.last_seen)),
                    ("happened_in_review_window", boolean(true)),
                    (
                        "catalog_category",
                        text(sanitize_fact_text(&item.catalog_category)),
                    ),
                    (
                        "catalog_background_class",
                        text(sanitize_fact_text(&item.catalog_background_class)),
                    ),
                    ("catalog_updater_class", boolean(updater_class)),
                    ("catalog_row_present", boolean(row.is_some())),
                    ("catalog_protocol_matches", boolean(protocol_matches)),
                    (
                        "catalog_service_name",
                        text(
                            row.filter(|_| protocol_matches)
                                .map_or("", |row| row.purpose.as_str()),
                        ),
                    ),
                    (
                        "catalog_cleartext",
                        boolean(row.is_some_and(|row| row.cleartext)),
                    ),
                    (
                        "catalog_usually_internal",
                        boolean(row.is_some_and(|row| row.usually_internal)),
                    ),
                ] {
                    push_scoped(
                        facts,
                        "scorecard_item_port",
                        &identity,
                        field,
                        value,
                        FactSource::CatalogPortMetadata,
                        observed_at,
                    );
                }
            }
        }

        if let Some(baseline) = baseline_apps.and_then(|apps| apps.get(&item.app_key)) {
            push_scoped(
                facts,
                "scorecard_item",
                &item.item_key,
                "baseline_ready",
                FactValue::Boolean(super::baseline::baseline_ready(
                    baseline.first_seen,
                    baseline.total_connections,
                    observed_at.0.div_euclid(1000),
                )),
                FactSource::Baseline,
                observed_at,
            );
            if !baseline.file_change_conn_key.is_empty()
                && let Some(detected) = baseline.file_change_detected
            {
                for (field, value) in [
                    (
                        "baseline_file_change_conn_key",
                        text(sanitize_fact_text(&baseline.file_change_conn_key)),
                    ),
                    (
                        "baseline_file_change_item_key",
                        text(sanitize_fact_text(&baseline.file_change_item_key)),
                    ),
                    ("baseline_file_change_detected", timestamp_seconds(detected)),
                ] {
                    push_scoped(
                        facts,
                        "scorecard_item",
                        &item.item_key,
                        field,
                        value,
                        FactSource::Baseline,
                        observed_at,
                    );
                }
            }
        }
    }
    if catalog_port_metadata.is_some() {
        push_singleton(
            facts,
            "scorecard",
            "item_port_rows_truncated",
            truncated_count(item_port_rows_total, item_port_rows_emitted),
            FactSource::CatalogPortMetadata,
            observed_at,
        );
    }
}

fn collect_rolling_window_facts(
    windows: &super::rolling_windows::RollingWindowsSnapshot,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    if let Some(started_ms) = windows.started_ms {
        push_singleton(
            facts,
            "rolling",
            "tracking_started_ms",
            FactValue::TimestampUnixMs(started_ms),
            FactSource::RollingWindows,
            observed_at,
        );
    }
    for (field, value) in [
        (
            "collected_at_ms",
            FactValue::TimestampUnixMs(windows.collected_at_ms),
        ),
        ("window_covered_ms", integer(windows.window_covered_ms)),
        (
            "active_connection_overflow_recent",
            boolean(windows.active_connection_overflow_recent),
        ),
        ("tracked_app_count", integer_usize(windows.apps.len())),
        ("evicted_app_count", integer(windows.evicted_apps)),
    ] {
        push_singleton(
            facts,
            "rolling",
            field,
            value,
            FactSource::RollingWindows,
            observed_at,
        );
    }
    for app in windows.apps.values() {
        for (field, value) in [
            ("app_key", text(app.app_key.clone())),
            ("app_display", text(sanitize_fact_text(&app.app_display))),
            (
                "distinct_destination_count",
                integer_usize(app.distinct_destinations),
            ),
            ("ring_entry_count", integer_usize(app.ring_entries)),
            ("window_covered_ms", integer(windows.window_covered_ms)),
            (
                "window_length_ms",
                signed_integer(super::thresholds::MANY_DESTINATIONS_WINDOW_MS),
            ),
        ] {
            push_scoped(
                facts,
                "rolling_app",
                &app.app_key,
                field,
                value,
                FactSource::RollingWindows,
                observed_at,
            );
        }
        if let Some(oldest_event_ms) = app.oldest_event_ms {
            push_scoped(
                facts,
                "rolling_app",
                &app.app_key,
                "oldest_event_ms",
                FactValue::TimestampUnixMs(oldest_event_ms),
                FactSource::RollingWindows,
                observed_at,
            );
        }
        if let Some(newest_event_ms) = app.newest_event_ms {
            push_scoped(
                facts,
                "rolling_app",
                &app.app_key,
                "newest_event_ms",
                FactValue::TimestampUnixMs(newest_event_ms),
                FactSource::RollingWindows,
                observed_at,
            );
        }
    }
}

fn collect_network_inventory_facts(
    inventory: &crate::network::NetworkInventory,
    observed_at: UnixMillis,
    facts: &mut Vec<Fact>,
) {
    push_singleton(
        facts,
        "network",
        "device_count",
        integer_usize(inventory.devices.len()),
        FactSource::NetworkInventory,
        observed_at,
    );
    let mut devices = inventory.devices.iter().collect::<Vec<_>>();
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    let total = devices.len();
    devices.truncate(MAX_COLLECTED_NETWORK_DEVICES);
    push_singleton(
        facts,
        "network",
        "device_rows_truncated",
        truncated_count(total, devices.len()),
        FactSource::NetworkInventory,
        observed_at,
    );
    for device in devices {
        for (field, value) in [
            ("id", text(device.id.clone())),
            ("display", text(sanitize_fact_text(&device.display_name()))),
            (
                "ipv4_addresses",
                FactValue::TextList(device.ipv4_addresses.clone()),
            ),
            (
                "ipv6_addresses",
                FactValue::TextList(device.ipv6_addresses.clone()),
            ),
            ("mac", text(device.mac.clone())),
            ("vendor", text(sanitize_fact_text(&device.vendor))),
            ("hostname", text(sanitize_fact_text(&device.hostname))),
            ("mdns_name", text(sanitize_fact_text(&device.mdns_name))),
            ("mdns_model", text(sanitize_fact_text(&device.mdns_model))),
            (
                "mdns_services",
                FactValue::TextList(sanitize_list(device.mdns_services.clone())),
            ),
            (
                "open_ports",
                FactValue::IntegerList(
                    device
                        .open_ports
                        .iter()
                        .map(|port| i64::from(*port))
                        .collect(),
                ),
            ),
            ("open_port_count", integer_usize(device.open_ports.len())),
            ("ssdp_server", text(sanitize_fact_text(&device.ssdp_server))),
            ("ssdp_type", text(sanitize_fact_text(&device.ssdp_type))),
            ("interface", text(device.interface.clone())),
            ("kind", text(device.kind.as_str())),
            (
                "user_kind",
                text(
                    device
                        .user_kind
                        .map(|kind| kind.as_str())
                        .unwrap_or_default(),
                ),
            ),
            ("confidence", integer(u64::from(device.confidence))),
            ("first_seen", timestamp_seconds(device.first_seen)),
            ("last_seen", timestamp_seconds(device.last_seen)),
            ("online", boolean(device.online)),
            ("user_label", text(sanitize_fact_text(&device.user_label))),
            (
                "has_user_label",
                boolean(!device.user_label.trim().is_empty()),
            ),
            ("gateway", boolean(device.gateway)),
            ("cluster", text(device.cluster.clone())),
        ] {
            push_scoped(
                facts,
                "network_device",
                &device.id,
                field,
                value,
                FactSource::NetworkInventory,
                observed_at,
            );
        }
    }
}

fn feature_state_detail(state: &FeatureState) -> &str {
    match state {
        FeatureState::Disabled | FeatureState::Enabled => "",
        FeatureState::Degraded(detail) | FeatureState::Failed(detail) => detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn typed_fact_map_serializes_deterministically() {
        let mut facts = FactMap::new();
        facts.insert(
            FactKey::new("rule_age_days").expect("valid fact key"),
            FactValue::Integer(15),
        );
        facts.insert(
            FactKey::new("allows_any").expect("valid fact key"),
            FactValue::Boolean(true),
        );

        let first = serde_json::to_string(&facts).expect("typed facts serialize");
        let second = serde_json::to_string(&facts).expect("typed facts serialize again");
        assert_eq!(first, second);
        assert_eq!(
            first,
            "{\"allows_any\":{\"type\":\"boolean\",\"value\":true},\"rule_age_days\":{\"type\":\"integer\",\"value\":15}}"
        );

        let decoded: FactMap = serde_json::from_str(&first).expect("typed facts deserialize");
        assert_eq!(decoded, facts);
    }

    #[test]
    fn fact_keys_reject_untyped_or_unbounded_identifiers() {
        assert!(FactKey::new("rule_age_days").is_ok());
        assert!(FactKey::new("").is_err());
        assert!(FactKey::new("Rule Age").is_err());
        assert!(FactKey::new("x".repeat(129)).is_err());
    }

    #[test]
    fn fact_snapshot_normalizes_input_order_deterministically() {
        let fact = Fact::new(
            FactKey::new("daemon_running").expect("valid fact key"),
            FactValue::Boolean(true),
            FactSource::DaemonStatus,
            UnixMillis(10),
        );
        let first = FactSnapshot::new(
            UnixMillis(20),
            vec![fact.clone(), fact.clone()],
            vec![FactSource::DaemonAudit, FactSource::DaemonAudit],
        );
        let second = FactSnapshot::new(
            UnixMillis(20),
            vec![fact.clone()],
            vec![FactSource::DaemonAudit],
        );
        assert_eq!(first, second);
        assert_eq!(first.facts, vec![fact]);
        assert_eq!(first.unavailable_sources, vec![FactSource::DaemonAudit]);
    }

    fn entity_value<'a>(
        snapshot: &'a FactSnapshot,
        collection: &str,
        identity: &str,
        field: &str,
    ) -> Option<&'a FactValue> {
        let key = scoped_fact_key(collection, identity, field).expect("valid scoped fact key");
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key == key)
            .map(|fact| &fact.value)
    }

    fn singleton_value<'a>(
        snapshot: &'a FactSnapshot,
        collection: &str,
        field: &str,
    ) -> Option<&'a FactValue> {
        let key = FactKey::new(format!("{collection}.status.{field}")).expect("valid fact key");
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key == key)
            .map(|fact| &fact.value)
    }

    #[test]
    fn sanitization_strips_controls_collapses_whitespace_and_caps_length() {
        assert_eq!(
            sanitize_fact_text("  line\nwith \u{7}control\tcharacters  "),
            "line with control characters"
        );
        let long = sanitize_fact_text(&"x".repeat(MAX_FACT_TEXT_CHARS + 20));
        assert_eq!(long.chars().count(), MAX_FACT_TEXT_CHARS);
        assert!(long.ends_with("..."));
        let exact = sanitize_fact_text(&"x".repeat(MAX_FACT_TEXT_CHARS));
        assert_eq!(exact.chars().count(), MAX_FACT_TEXT_CHARS);
        assert!(!exact.ends_with("..."));
        let whitespace_boundary = sanitize_fact_text(&format!("{} y", "x".repeat(255)));
        assert_eq!(whitespace_boundary.chars().count(), MAX_FACT_TEXT_CHARS);
        assert!(whitespace_boundary.ends_with("..."));
    }

    #[test]
    fn empty_input_marks_every_fact_source_unavailable() {
        let snapshot = collect_facts(FactCollectorInput::default(), UnixMillis(1));
        assert!(snapshot.facts.is_empty());
        assert_eq!(
            snapshot.unavailable_sources,
            vec![
                FactSource::FirewallRules,
                FactSource::FirewallStatus,
                FactSource::AdblockStatus,
                FactSource::AdblockRecentQueries,
                FactSource::DaemonStatus,
                FactSource::TlsInspectionStatus,
                FactSource::DnsBypassConfig,
                FactSource::ForwardedDeviceRules,
                FactSource::Scorecard,
                FactSource::ThreatIndicatorHits,
                FactSource::NetworkInventory,
                FactSource::DaemonAudit,
                FactSource::Baseline,
                FactSource::CatalogPurpose,
                FactSource::StatusHistory,
                FactSource::NetworkHistory,
                FactSource::DailyCounters,
                FactSource::RollingWindows,
                FactSource::CatalogPortMetadata,
                FactSource::CatalogDnsMetadata,
                FactSource::ScorecardFeedback,
                FactSource::LiveConnections,
                FactSource::DnsCache,
                FactSource::AppHealth,
            ]
        );
        const {
            assert!(!DAEMON_AUDIT_IPC_AVAILABLE);
        }
    }

    fn collector_rule(id: &str, priority: RulePriority, note: &str) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("example.com".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            lifetime: RuleLifetime::Permanent,
            priority,
            group: "User rules".into(),
            note: note.into(),
            created_unix_ms: 100,
            hit_count: 0,
            ..FirewallRule::default()
        }
    }

    #[test]
    fn effective_rule_ports_include_legacy_single_port_once() {
        let mut rule = collector_rule("rule-legacy", RulePriority::Normal, "");
        rule.remote_ports.clear();
        rule.remote_port = Some(443);
        assert_eq!(
            effective_rule_ports(&rule).as_slice(),
            &[snm_core::PortRange::single(443)]
        );
        rule.remote_ports = vec![snm_core::PortRange::single(443)];
        assert_eq!(
            effective_rule_ports(&rule).as_slice(),
            &[snm_core::PortRange::single(443)]
        );
    }

    #[test]
    fn covered_port_count_unions_overlapping_ranges() {
        let ranges = [
            snm_core::PortRange { start: 80, end: 90 },
            snm_core::PortRange { start: 85, end: 95 },
            snm_core::PortRange {
                start: 100,
                end: 100,
            },
        ];
        assert_eq!(covered_port_count(&ranges), 17);
    }

    #[test]
    fn firewall_collection_is_deterministic_sanitized_and_scoped() {
        let first_status = FirewallDaemonStatus {
            enabled: true,
            active: true,
            rules: vec![
                collector_rule("rule-b", RulePriority::Normal, "second"),
                collector_rule("rule-a", RulePriority::High, "line\nwith \u{7}control"),
            ],
            ..FirewallDaemonStatus::default()
        };
        let mut second_status = first_status.clone();
        second_status.rules.reverse();

        let first = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&first_status),
                ..FactCollectorInput::default()
            },
            UnixMillis(10_000),
        );
        let second = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&second_status),
                ..FactCollectorInput::default()
            },
            UnixMillis(10_000),
        );

        assert_eq!(first, second);
        assert_eq!(
            singleton_value(&first, "firewall", "enabled"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(&first, "firewall_rule", "rule-a", "note"),
            Some(&FactValue::Text("line with control".into()))
        );
        assert_eq!(
            entity_value(&first, "firewall_rule", "rule-a", "precedence_index"),
            Some(&FactValue::Integer(0))
        );
        assert_eq!(
            entity_value(&first, "firewall_rule", "rule-b", "precedence_index"),
            Some(&FactValue::Integer(1))
        );
        assert_eq!(
            entity_value(&first, "firewall_rule", "rule-a", "has_remote_host"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &first,
                "firewall_rule",
                "rule-a",
                "remote_port_covered_count"
            ),
            Some(&FactValue::Integer(1))
        );
        assert!(
            !first
                .unavailable_sources
                .contains(&FactSource::FirewallRules)
        );
        assert!(first.unavailable_sources.contains(&FactSource::DaemonAudit));
    }

    #[test]
    fn firewall_catalog_service_facts_treat_any_as_a_rule_transport_wildcard() {
        let mut rule = collector_rule("rule-any", RulePriority::Normal, "");
        rule.remote_ports = vec![snm_core::PortRange::single(80)];
        rule.protocol = Some("any".into());
        let status = FirewallDaemonStatus {
            enabled: true,
            active: true,
            rules: vec![rule],
            ..FirewallDaemonStatus::default()
        };
        let mut rows = BTreeMap::new();
        rows.insert(
            80,
            crate::catalog::CatalogPortMetadata {
                port: 80,
                protocols: "tcp".into(),
                purpose: "web".into(),
                cleartext: true,
                usually_internal: false,
                note: "fixture".into(),
                source_type: "fixture".into(),
                source_ref: "fixture".into(),
            },
        );
        let catalog = CatalogPortMetadataBatch {
            rows,
            omitted_port_count: 0,
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                catalog_port_metadata: Some(&catalog),
                ..FactCollectorInput::default()
            },
            UnixMillis(10_000),
        );
        let port_identity = length_encoded_identity(&["rule-any", "any", "80"]);
        assert_eq!(
            entity_value(
                &snapshot,
                "firewall_rule_port",
                &port_identity,
                "catalog_protocol_matches"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "firewall_rule_port",
                &port_identity,
                "service_name"
            ),
            Some(&FactValue::Text("web".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "firewall_rule", "rule-any", "service_name"),
            Some(&FactValue::Text("web".into()))
        );
    }

    fn adblock_status_with_queries(
        recent_queries: Vec<snm_core::AdblockQueryLogEntry>,
    ) -> AdblockStatus {
        AdblockStatus {
            enabled: true,
            resolver_running: true,
            paused_until_unix_ms: 0,
            listen_port: 53,
            bound_addresses: vec!["127.0.0.1".into()],
            upstreams: vec!["192.0.2.53".into()],
            blocked_answer: "refused".into(),
            query_log_mode: "full".into(),
            encrypted_dns: snm_core::EncryptedDnsConfig::default(),
            encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus::default(),
            lan_dns: snm_core::LanDnsRuntimeStatus::default(),
            domain_rule_count: 1,
            network_rule_count: 0,
            unsupported_lines: 0,
            lists: Vec::new(),
            stats: snm_core::AdblockStats::default(),
            recent_queries,
            personal_allow_content: "@@||broad.example^\n! comment\n".into(),
            personal_block_content: String::new(),
            last_error: None,
        }
    }

    #[test]
    fn adblock_queries_aggregate_bounded_process_evidence_and_windows() {
        let observed_at = UnixMillis(2_000_000_000);
        let query = |time_unix_ms| snm_core::AdblockQueryLogEntry {
            time_unix_ms,
            name: "Tracker.Example.".into(),
            query_type: "A".into(),
            result: "blocked".into(),
            matched_pattern: Some("||tracker.example^".into()),
            list_id: Some(2),
            client_addr: Some("127.0.0.1:5353".into()),
            client_pid: Some(4242),
            client_process_name: Some("browser\ninjected".into()),
            client_exe: Some("/usr/bin/browser".into()),
        };
        let status = adblock_status_with_queries(vec![
            query(1_999_000_000),
            query(1_970_000_000),
            query(1_000),
        ]);
        let snapshot = collect_facts(
            FactCollectorInput {
                adblock_status: Some(&status),
                ..FactCollectorInput::default()
            },
            observed_at,
        );
        let key = QueryAggregateKey {
            domain: "tracker.example".into(),
            result: "blocked".into(),
            list_id: Some(2),
            pattern: "||tracker.example^".into(),
        };
        let identity = key.identity();

        assert_eq!(
            entity_value(&snapshot, "adblock_query", &identity, "count"),
            Some(&FactValue::Integer(3))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query", &identity, "count_last_hour"),
            Some(&FactValue::Integer(1))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query", &identity, "count_last_24h"),
            Some(&FactValue::Integer(2))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "adblock_query",
                &identity,
                "client_process_names"
            ),
            Some(&FactValue::TextList(vec!["browser injected".into()]))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query", &identity, "client_exe_present"),
            Some(&FactValue::Boolean(true))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::AdblockRecentQueries)
        );
    }

    #[test]
    fn adblock_query_events_emit_bounded_attribution_catalog_and_lookalike_facts() {
        let observed_at = UnixMillis(2_000_000_000);
        let attributed = snm_core::AdblockQueryLogEntry {
            time_unix_ms: 1_999_000_000,
            name: "Microsft.Com.".into(),
            query_type: "A".into(),
            result: "forwarded".into(),
            matched_pattern: None,
            list_id: None,
            client_addr: Some("127.0.0.1".into()),
            client_pid: Some(4242),
            client_process_name: Some("sample".into()),
            client_exe: Some("/usr/bin/sample".into()),
        };
        let mut unattributed = attributed.clone();
        unattributed.time_unix_ms = 1_998_000_000;
        unattributed.client_process_name = None;
        unattributed.client_exe = None;
        unattributed.client_pid = None;
        let status = adblock_status_with_queries(vec![unattributed, attributed]);
        let metadata = CatalogDnsMetadataBatch {
            apps: BTreeMap::from([(
                "sample".to_string(),
                CatalogDnsAppMetadata {
                    app_key: "sample".into(),
                    process_name: "sample".into(),
                    exe: "/usr/bin/sample".into(),
                    display_name: "Sample App".into(),
                    catalog_matched: true,
                    catalog_entry_name: "sample-entry".into(),
                    catalog_category: "email".into(),
                    catalog_background_class: "interactive".into(),
                    expected_domain_suffixes: vec!["sample.example".into()],
                    expected_domain_suffixes_truncated: false,
                },
            )]),
            omitted_app_count: 0,
            lookalike_services: std::sync::Arc::new(
                crate::assistant::dns_detectors::DnsLookAlikeServiceIndex::new(vec![
                    "microsoft.com".to_string(),
                ]),
            ),
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                adblock_status: Some(&status),
                catalog_dns_metadata: Some(&metadata),
                ..FactCollectorInput::default()
            },
            observed_at,
        );

        assert_eq!(
            entity_value(&snapshot, "adblock_query_event", "0000", "name"),
            Some(&FactValue::Text("Microsft.Com".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query_event", "0000", "app_key"),
            Some(&FactValue::Text("sample".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query_event", "0000", "attributed"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "adblock_query_event",
                "0000",
                "lookalike_catalog_checked"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "adblock_query_event",
                "0000",
                "lookalike_catalog_domain"
            ),
            Some(&FactValue::Text("microsoft.com".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "adblock_query_event", "0001", "app_key"),
            Some(&FactValue::Text(String::new()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "adblock_query_event",
                "0001",
                "lookalike_catalog_checked"
            ),
            Some(&FactValue::Boolean(false))
        );
        assert_eq!(
            entity_value(&snapshot, "dns_app_catalog", "sample", "display"),
            Some(&FactValue::Text("Sample App".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "dns_app_catalog", "sample", "catalog_category"),
            Some(&FactValue::Text("email".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "dns_app_catalog",
                "sample",
                "expected_domain_suffixes"
            ),
            Some(&FactValue::TextList(vec!["sample.example".into()]))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::CatalogDnsMetadata)
        );
    }

    #[test]
    fn daemon_tls_and_network_collectors_emit_typed_sanitized_rows() {
        let daemon = DaemonStatus {
            protocol_version: 1,
            daemon_version: "test-daemon".into(),
            started_unix_ms: 1_000,
            uptime_seconds: 42,
            protection: FeatureState::Enabled,
            dns: snm_core::CapabilityStatus {
                name: "dns".into(),
                state: FeatureState::Enabled,
                detail: String::new(),
            },
            firewall: snm_core::CapabilityStatus {
                name: "firewall".into(),
                state: FeatureState::Degraded("backend\nwarning".into()),
                detail: "detail".into(),
            },
            pid: 1234,
            install_path_insecure: false,
        };
        let mut tls_config = snm_core::TlsInspectionConfig::default();
        tls_config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "scope-a".into(),
            enabled: true,
            kind: TlsInspectionScopeKind::Domain,
            action: TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ..snm_core::TlsInspectionScopeEntry::default()
        });
        let tls = TlsInspectionStatus {
            enabled: true,
            config: tls_config,
            recent_flows: vec![snm_core::TlsFlowDecision {
                remote: "192.0.2.10:4444".into(),
                host: "example.com".into(),
                port: 443,
                state: "inspected".into(),
                detail: "line\nbreak".into(),
                time_unix_ms: 2_000,
            }],
            ..TlsInspectionStatus::default()
        };
        let inventory = crate::network::NetworkInventory {
            devices: vec![crate::network::NetworkDevice {
                id: "mac:aa:bb:cc:dd:ee:ff".into(),
                ipv4_addresses: vec!["192.0.2.20".into()],
                user_label: "Kitchen\nTV".into(),
                open_ports: vec![80, 443],
                first_seen: 50,
                last_seen: 100,
                online: true,
                ..crate::network::NetworkDevice::default()
            }],
            ..crate::network::NetworkInventory::default()
        };

        let snapshot = collect_facts(
            FactCollectorInput {
                daemon_status: Some(&daemon),
                tls_status: Some(&tls),
                network_inventory: Some(&inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(100_000),
        );

        assert_eq!(
            singleton_value(&snapshot, "daemon", "uptime_seconds"),
            Some(&FactValue::Integer(42))
        );
        assert_eq!(
            entity_value(&snapshot, "tls_scope", "scope-a", "action"),
            Some(&FactValue::Text("inspect".into()))
        );
        let flow_identity = "2000|192.0.2.10:4444|example.com|443|inspected";
        assert_eq!(
            entity_value(&snapshot, "tls_flow", flow_identity, "detail"),
            Some(&FactValue::Text("line break".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_device",
                "mac:aa:bb:cc:dd:ee:ff",
                "display"
            ),
            Some(&FactValue::Text("Kitchen TV".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_device",
                "mac:aa:bb:cc:dd:ee:ff",
                "open_port_count"
            ),
            Some(&FactValue::Integer(2))
        );
    }

    #[test]
    fn rolling_window_facts_include_window_coverage_and_bounded_rows() {
        let mut apps = BTreeMap::new();
        apps.insert(
            "example".to_string(),
            super::super::rolling_windows::RollingAppDestinationSummary {
                app_key: "example".into(),
                app_display: "Example App".into(),
                distinct_destinations: 40,
                ring_entries: 41,
                oldest_event_ms: Some(90_000),
                newest_event_ms: Some(99_000),
            },
        );
        let rolling = super::super::rolling_windows::RollingWindowsSnapshot {
            started_ms: Some(0),
            collected_at_ms: 100_000,
            window_covered_ms: 100_000,
            active_connection_overflow_recent: false,
            evicted_apps: 2,
            apps,
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                rolling_windows: Some(&rolling),
                ..FactCollectorInput::default()
            },
            UnixMillis(100_000),
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::RollingWindows)
        );
        assert_eq!(
            singleton_value(&snapshot, "rolling", "window_covered_ms"),
            Some(&FactValue::Integer(100_000))
        );
        assert_eq!(
            entity_value(&snapshot, "rolling_app", "example", "window_covered_ms"),
            Some(&FactValue::Integer(100_000))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "rolling_app",
                "example",
                "distinct_destination_count"
            ),
            Some(&FactValue::Integer(40))
        );
        assert_eq!(
            entity_value(&snapshot, "rolling_app", "example", "window_length_ms"),
            Some(&FactValue::Integer(10 * 60 * 1000))
        );
    }

    #[test]
    fn tls_flow_cap_keeps_newest_rows_and_reports_omission_count() {
        let tls = TlsInspectionStatus {
            recent_flows: (0..(MAX_COLLECTED_TLS_FLOWS + 4))
                .map(|index| snm_core::TlsFlowDecision {
                    remote: "192.0.2.10:4444".into(),
                    host: format!("host-{index}.example"),
                    port: 443,
                    state: "inspected".into(),
                    detail: String::new(),
                    time_unix_ms: index as u64,
                })
                .collect(),
            ..TlsInspectionStatus::default()
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                tls_status: Some(&tls),
                ..FactCollectorInput::default()
            },
            UnixMillis(100_000),
        );
        let newest_time = (MAX_COLLECTED_TLS_FLOWS + 3) as u64;
        let newest_identity = format!(
            "{}|192.0.2.10:4444|host-{}.example|443|inspected",
            newest_time,
            MAX_COLLECTED_TLS_FLOWS + 3
        );

        assert_eq!(
            singleton_value(&snapshot, "tls", "flow_rows_truncated"),
            Some(&FactValue::Integer(4))
        );
        assert_eq!(
            entity_value(&snapshot, "tls_flow", &newest_identity, "host"),
            Some(&FactValue::Text(format!(
                "host-{}.example",
                MAX_COLLECTED_TLS_FLOWS + 3
            )))
        );
    }

    #[test]
    fn scorecard_items_expose_typed_factor_and_decision_facts() {
        let item = crate::scorecard::ScoredItem {
            item_key: "app|host".into(),
            app_key: "app".into(),
            host_key: "host".into(),
            app_name: "Example App".into(),
            exe: "/opt/example".into(),
            destination: "host.example".into(),
            remote_ip: "192.0.2.10".into(),
            proto: "tcp".into(),
            ports: vec![443],
            country: "US".into(),
            asn: "Example ASN".into(),
            service: "https".into(),
            catalog_category: "security".into(),
            catalog_entry_name: "example-entry".into(),
            catalog_expected_domain_suffixes: vec!["Example.COM".into(), "example.com".into()],
            catalog_linked_service_domain_suffixes: vec!["HOST".into()].into(),
            catalog_protected_path: true,
            catalog_file_name_match: true,
            catalog_dual_use: true,
            catalog_install_folders: vec!["/opt/example".into()],
            catalog_location_hint_count: 1,
            catalog_unresolved_location_hint_count: 0,
            catalog_background_class: String::new(),
            catalog_domain_purpose_tags: Vec::new(),
            active_now: true,
            active_leaves_computer: true,
            active_outbound_initiation_observed: true,
            is_local: false,
            first_seen: 90,
            last_seen: 100,
            conn: crate::models::Connection::default(),
            result: crate::scorecard::ScoreResult {
                rule_score: 40,
                attention_score: 55,
                band: crate::scorecard::ScoreBand::Review,
                hits: vec![crate::scorecard::FactorHit {
                    id: "S04",
                    points: 10,
                    text: "new destination".into(),
                    link: None,
                    inactive: false,
                }],
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: "ready".into(),
            decision: 1,
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
            context_facts: crate::scorecard::ContextFacts::default(),
            history: Vec::new(),
        };
        let items = [item.clone()];
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(&items),
                ..FactCollectorInput::default()
            },
            UnixMillis(100_000),
        );

        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "band"),
            Some(&FactValue::Text("review".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "main_factor_id"),
            Some(&FactValue::Text("S04".into()))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "decision"),
            Some(&FactValue::Integer(1))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "catalog_category"),
            Some(&FactValue::Text("security".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_entry_name"
            ),
            Some(&FactValue::Text("example-entry".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_expected_domain_suffixes"
            ),
            Some(&FactValue::TextList(vec!["example.com".into()])),
            "expected suffix facts are lowercase-normalized by the evaluator boundary and deduplicated"
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_linked_service_domain_matches_destination"
            ),
            Some(&FactValue::Boolean(true)),
            "the linked-service match fact is derived with case-normalized exact/dot-boundary matching"
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_protected_path"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_file_name_match"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "catalog_dual_use"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_install_folders"
            ),
            Some(&FactValue::TextList(vec!["/opt/example".into()]))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_location_hint_count"
            ),
            Some(&FactValue::Integer(1))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "catalog_unresolved_location_hint_count"
            ),
            Some(&FactValue::Integer(0))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "active_now"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "active_leaves_computer"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|host",
                "active_outbound_initiation_observed"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(&snapshot, "scorecard_item", "app|host", "is_local"),
            Some(&FactValue::Boolean(false))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::Scorecard)
        );
        assert!(
            snapshot
                .unavailable_sources
                .contains(&FactSource::ScorecardFeedback)
        );

        let mut dt23_item = item;
        dt23_item.decision = 0;
        dt23_item.decision_source = Some(crate::scorecard::ScorecardFeedbackSource::Item);
        dt23_item.ports = vec![80];
        dt23_item.history = vec![crate::scorecard::ScoreHistoryPoint {
            day: 10,
            score: 20,
            band: crate::scorecard::ScoreBand::Low,
        }];
        let items = [dt23_item];
        let mut catalog_rows = BTreeMap::new();
        catalog_rows.insert(
            80,
            crate::catalog::CatalogPortMetadata {
                port: 80,
                protocols: "tcp".into(),
                purpose: "web".into(),
                cleartext: true,
                usually_internal: false,
                note: "fixture".into(),
                source_type: "fixture".into(),
                source_ref: "fixture".into(),
            },
        );
        let catalog = CatalogPortMetadataBatch {
            rows: catalog_rows,
            omitted_port_count: 0,
        };
        let mut feedback = HashMap::new();
        feedback.insert(
            "app|host".to_string(),
            crate::scorecard::ScorecardFeedbackDecision { label: 0, ts: 200 },
        );
        let marks = Vec::new();
        let dt23_snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(&items),
                catalog_port_metadata: Some(&catalog),
                scorecard_feedback: Some(&feedback),
                scorecard_marks: Some(&marks),
                ..FactCollectorInput::default()
            },
            UnixMillis(100_000),
        );
        assert_eq!(
            entity_value(
                &dt23_snapshot,
                "scorecard_item",
                "app|host",
                "looks_fine_ts"
            ),
            Some(&FactValue::TimestampUnixMs(200_000))
        );
        let history_identity = length_encoded_identity(&["app|host", "10"]);
        assert_eq!(
            entity_value(
                &dt23_snapshot,
                "scorecard_score_history",
                &history_identity,
                "day_start"
            ),
            Some(&FactValue::TimestampUnixMs(10 * 24 * 60 * 60 * 1000))
        );
        assert_eq!(
            entity_value(
                &dt23_snapshot,
                "scorecard_score_history",
                &history_identity,
                "timestamp_precision"
            ),
            Some(&FactValue::Text("utc_day".into()))
        );
        let port_identity = length_encoded_identity(&["app|host", "tcp", "80"]);
        assert_eq!(
            entity_value(
                &dt23_snapshot,
                "scorecard_item_port",
                &port_identity,
                "catalog_cleartext"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &dt23_snapshot,
                "scorecard_item_port",
                &port_identity,
                "happened_in_review_window"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert!(
            !dt23_snapshot
                .unavailable_sources
                .contains(&FactSource::CatalogPortMetadata)
        );
        assert!(
            !dt23_snapshot
                .unavailable_sources
                .contains(&FactSource::ScorecardFeedback)
        );
    }

    #[test]
    fn scorecard_items_expose_baseline_and_domain_purpose_post_scoring_facts() {
        let mut item = crate::scorecard::ScoredItem {
            item_key: "app|update.example.com".into(),
            app_key: "app".into(),
            host_key: "update.example.com".into(),
            app_name: "Example App".into(),
            exe: "/opt/example".into(),
            destination: "update.example.com".into(),
            remote_ip: "192.0.2.10".into(),
            proto: "tcp".into(),
            ports: vec![443],
            country: String::new(),
            asn: String::new(),
            service: "https".into(),
            catalog_category: String::new(),
            catalog_entry_name: String::new(),
            catalog_expected_domain_suffixes: Vec::new(),
            catalog_linked_service_domain_suffixes: Default::default(),
            catalog_protected_path: false,
            catalog_file_name_match: false,
            catalog_dual_use: false,
            catalog_install_folders: Vec::new(),
            catalog_location_hint_count: 0,
            catalog_unresolved_location_hint_count: 0,
            catalog_background_class: "interactive".into(),
            catalog_domain_purpose_tags: vec![
                crate::catalog::CatalogDomainPurposeTag {
                    domain_suffix: "example.com".into(),
                    purpose: "update".into(),
                    source_type: "test".into(),
                    source_ref: "fixture".into(),
                },
                crate::catalog::CatalogDomainPurposeTag {
                    domain_suffix: "example.com".into(),
                    purpose: "update".into(),
                    source_type: "test".into(),
                    source_ref: "fixture".into(),
                },
            ],
            active_now: false,
            active_leaves_computer: false,
            active_outbound_initiation_observed: false,
            is_local: false,
            first_seen: 90,
            last_seen: 100,
            conn: crate::models::Connection::default(),
            result: crate::scorecard::ScoreResult {
                rule_score: 0,
                attention_score: 0,
                band: crate::scorecard::ScoreBand::Low,
                hits: Vec::new(),
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: "ready".into(),
            decision: -1,
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
            context_facts: crate::scorecard::ContextFacts::default(),
            history: Vec::new(),
        };
        item.catalog_domain_purpose_tags[1].source_ref = "duplicate-fixture".into();
        let items = [item];
        let baseline = crate::assistant::baseline::AssistantBaselineApp {
            app_key: "app".into(),
            first_seen: 0,
            last_seen: 100,
            total_connections: 200,
            exe_path: "/opt/example".into(),
            file_size: Some(101),
            file_modified_unix_ns: Some(2_000),
            file_observed: Some(100),
            file_change_conn_key: "proving-connection".into(),
            file_change_item_key: "app|update.example.com".into(),
            file_change_previous_size: Some(100),
            file_change_previous_modified_unix_ns: Some(1_000),
            file_change_detected: Some(90),
        };
        let baselines = HashMap::from([("app".to_string(), baseline)]);
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(&items),
                baseline_apps: Some(&baselines),
                ..FactCollectorInput::default()
            },
            UnixMillis(700_000_000),
        );

        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "catalog_background_class"
            ),
            Some(&FactValue::Text("interactive".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "catalog_domain_purpose_tags"
            ),
            Some(&FactValue::TextList(vec!["update@example.com".into()]))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "baseline_ready"
            ),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "baseline_file_change_conn_key"
            ),
            Some(&FactValue::Text("proving-connection".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "baseline_file_change_item_key"
            ),
            Some(&FactValue::Text("app|update.example.com".into()))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "scorecard_item",
                "app|update.example.com",
                "baseline_file_change_detected"
            ),
            Some(&FactValue::TimestampUnixMs(90_000))
        );
        for (field, source) in [
            ("catalog_domain_purpose_tags", FactSource::CatalogPurpose),
            ("baseline_ready", FactSource::Baseline),
        ] {
            let key = scoped_fact_key("scorecard_item", "app|update.example.com", field)
                .expect("valid scoped key");
            assert_eq!(
                snapshot
                    .facts
                    .iter()
                    .find(|fact| fact.key == key)
                    .map(|fact| fact.source),
                Some(source)
            );
        }
        assert!(!snapshot.unavailable_sources.contains(&FactSource::Baseline));
    }

    #[test]
    fn network_history_facts_expose_exact_app_port_and_store_age_evidence() {
        use crate::assistant::network_history::{
            NetworkHistoryApp, NetworkHistoryPort, NetworkHistoryPortReuse, NetworkHistorySnapshot,
        };
        let app_key = "example.app";
        let mut history = NetworkHistorySnapshot {
            history_since_ms: Some(10_000),
            ..NetworkHistorySnapshot::default()
        };
        history.apps.insert(
            app_key.into(),
            NetworkHistoryApp {
                app_key: app_key.into(),
                first_seen_ms: 20_000,
                last_seen_ms: 30_000,
                days_seen: 2,
                exe_mtime_ms: Some(15_000),
            },
        );
        history.ports.insert(
            (app_key.into(), "tcp".into(), 443),
            NetworkHistoryPort {
                app_key: app_key.into(),
                proto: "tcp".into(),
                port: 443,
                first_seen_ms: 20_000,
                last_seen_ms: 30_000,
                count: 1,
            },
        );
        history.port_reuse_observations.insert(
            (app_key.into(), "tcp".into(), 443),
            NetworkHistoryPortReuse {
                prior_last_seen_ms: 20_000,
                reused_first_seen_ms: 25_000,
            },
        );
        let snapshot = collect_facts(
            FactCollectorInput {
                network_history: Some(&history),
                ..FactCollectorInput::default()
            },
            UnixMillis(40_000),
        );
        assert_eq!(
            snapshot
                .facts
                .iter()
                .find(|fact| fact.key.as_str() == "history_since_ms")
                .map(|fact| &fact.value),
            Some(&FactValue::TimestampUnixMs(10_000))
        );
        assert_eq!(
            entity_value(&snapshot, "network_app", app_key, "first_ever_seen_ms"),
            Some(&FactValue::TimestampUnixMs(20_000))
        );
        assert_eq!(
            entity_value(&snapshot, "network_app", app_key, "install_or_update_ms"),
            Some(&FactValue::TimestampUnixMs(15_000))
        );
        assert_eq!(
            entity_value(&snapshot, "network_app", app_key, "ports_seen"),
            Some(&FactValue::IntegerList(vec![443]))
        );
        let port_identity = format!("{app_key}\0tcp\u{0}443");
        assert_eq!(
            entity_value(&snapshot, "network_app_port", &port_identity, "count"),
            Some(&FactValue::Integer(1))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_app_port",
                &port_identity,
                "reuse_prior_last_seen_ms"
            ),
            Some(&FactValue::TimestampUnixMs(20_000))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_app_port",
                &port_identity,
                "reuse_gap_ms"
            ),
            Some(&FactValue::DurationMs(5_000))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::NetworkHistory)
        );
    }

    #[test]
    fn daily_counter_facts_use_scoped_exact_values_and_store_age_evidence() {
        use crate::assistant::daily_counters::{
            DailyCounterSnapshot, DailyDomainCounter, DailyThreatCounter,
        };
        let counters = DailyCounterSnapshot {
            history_since_ms: Some(10_000),
            domains: vec![DailyDomainCounter {
                domain: "Example.COM".into(),
                total_7d: 9,
                blocked_24h: 5,
                listed_7d: 7,
            }],
            threats: vec![DailyThreatCounter {
                direction: "out".into(),
                kind: "ip".into(),
                list_name: "Threat List".into(),
                subject: "browser".into(),
                target: "192.0.2.10".into(),
                count_24h: 2,
                count_7d: 3,
            }],
            domain_rows_truncated: 4,
            threat_rows_truncated: 2,
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                daily_counters: Some(&counters),
                ..FactCollectorInput::default()
            },
            UnixMillis(40_000),
        );
        assert_eq!(
            snapshot
                .facts
                .iter()
                .find(|fact| fact.key.as_str() == "daily_counter_history_since_ms")
                .map(|fact| &fact.value),
            Some(&FactValue::TimestampUnixMs(10_000))
        );
        assert_eq!(
            entity_value(&snapshot, "daily_dns_domain", "Example.COM", "blocked_24h"),
            Some(&FactValue::Integer(5))
        );
        assert_eq!(
            entity_value(&snapshot, "daily_dns_domain", "Example.COM", "listed_7d"),
            Some(&FactValue::Integer(7))
        );
        let threat_identity = "out\0ip\0Threat List\0browser\u{0}192.0.2.10";
        assert_eq!(
            entity_value(&snapshot, "daily_threat", threat_identity, "count_24h"),
            Some(&FactValue::Integer(2))
        );
        assert_eq!(
            entity_value(&snapshot, "daily_threat", threat_identity, "list_name"),
            Some(&FactValue::Text("Threat List".into()))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::DailyCounters)
        );
    }

    #[test]
    fn dt27b_live_dns_cache_and_network_runtime_facts_are_bounded_and_explicit() {
        let live = LiveConnectionReviewBatch {
            connections: vec![LiveConnectionReviewRow {
                connection_key: "conn-a".into(),
                app_key: "sample".into(),
                app: "Sample App".into(),
                exe: "/usr/bin/sample".into(),
                proto: "tcp".into(),
                destination: "192.0.2.10".into(),
                port: 443,
                exact_start_time_unix_ms: None,
            }],
            omitted_connection_count: 2,
        };
        let dns_cache = BTreeSet::from(["192.0.2.20".to_string()]);
        let mut history = crate::assistant::network_history::NetworkHistorySnapshot::default();
        history.active_connections.push(
            crate::assistant::network_history::NetworkHistoryActiveConnection {
                connection_key: "conn-a".into(),
                first_observed_ms: 10_000,
                app_key: "sample".into(),
                exe_path: "/usr/bin/sample".into(),
                proto: "tcp".into(),
                remote_ip: "192.0.2.10".into(),
                remote_port: 443,
                country: "NL".into(),
            },
        );
        history.device_transitions.insert(
            "aa:bb:cc:00:00:01".into(),
            crate::assistant::network_history::NetworkHistoryDeviceTransition {
                mac: "aa:bb:cc:00:00:01".into(),
                previous_ip: "192.168.1.20".into(),
                current_ip: "192.168.1.30".into(),
                previous_ports: vec![80],
                current_ports: vec![80, 443],
                observed_ms: 20_000,
            },
        );
        let snapshot = collect_facts(
            FactCollectorInput {
                network_history: Some(&history),
                live_connections: Some(&live),
                dns_cache_ips: Some(&dns_cache),
                ..FactCollectorInput::default()
            },
            UnixMillis(30_000),
        );
        assert_eq!(
            entity_value(&snapshot, "live_connection", "conn-a", "start_time_known"),
            Some(&FactValue::Boolean(false))
        );
        assert_eq!(
            singleton_value(&snapshot, "live_connection", "omitted_connection_count"),
            Some(&FactValue::Integer(2))
        );
        assert_eq!(
            entity_value(&snapshot, "dns_cache_entry", "192.0.2.20", "present"),
            Some(&FactValue::Boolean(true))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_active_connection",
                "conn-a",
                "first_observed_ms"
            ),
            Some(&FactValue::TimestampUnixMs(10_000))
        );
        assert_eq!(
            entity_value(
                &snapshot,
                "network_device_transition",
                "aa:bb:cc:00:00:01",
                "current_ip"
            ),
            Some(&FactValue::Text("192.168.1.30".into()))
        );
        assert!(
            !snapshot
                .unavailable_sources
                .contains(&FactSource::LiveConnections)
        );
        assert!(!snapshot.unavailable_sources.contains(&FactSource::DnsCache));

        let over_dns = (0..=MAX_COLLECTED_DNS_CACHE_IPS)
            .map(|index| format!("192.0.2.{index:04}"))
            .collect::<BTreeSet<_>>();
        let over_dns_snapshot = collect_facts(
            FactCollectorInput {
                dns_cache_ips: Some(&over_dns),
                ..FactCollectorInput::default()
            },
            UnixMillis(30_000),
        );
        assert_eq!(
            singleton_value(&over_dns_snapshot, "dns_cache", "row_count"),
            Some(&FactValue::Integer(MAX_COLLECTED_DNS_CACHE_IPS as i64))
        );
        assert_eq!(
            singleton_value(&over_dns_snapshot, "dns_cache", "rows_truncated"),
            Some(&FactValue::Integer(1))
        );

        let over_live = LiveConnectionReviewBatch {
            connections: (0..=MAX_COLLECTED_LIVE_CONNECTIONS)
                .map(|index| LiveConnectionReviewRow {
                    connection_key: format!("conn-{index}"),
                    app_key: "sample".into(),
                    app: "Sample".into(),
                    exe: "/usr/bin/sample".into(),
                    proto: "tcp".into(),
                    destination: "192.0.2.10".into(),
                    port: 443,
                    exact_start_time_unix_ms: None,
                })
                .collect(),
            omitted_connection_count: 0,
        };
        let over_live_snapshot = collect_facts(
            FactCollectorInput {
                live_connections: Some(&over_live),
                ..FactCollectorInput::default()
            },
            UnixMillis(30_000),
        );
        assert_eq!(
            singleton_value(&over_live_snapshot, "live_connection", "rows_truncated"),
            Some(&FactValue::Integer(1))
        );
    }

    #[test]
    fn status_history_facts_use_owner_visible_keys_and_bounded_lists() {
        use crate::assistant::status_history::{
            StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
            status_history_snapshot_for_test,
        };
        fn history_row(
            ts_ms: i64,
            source: StatusHistorySource,
            subject: &str,
            state: StatusHistoryState,
            reason: StatusReasonCode,
            detail: Option<i64>,
        ) -> StatusHistoryRow {
            StatusHistoryRow {
                ts_ms,
                source,
                subject: subject.into(),
                state,
                reason_code: reason,
                detail_int: detail,
            }
        }
        let history = status_history_snapshot_for_test(vec![
            history_row(
                40_000,
                StatusHistorySource::FirewallEnabled,
                "",
                StatusHistoryState::Off,
                StatusReasonCode::Observed,
                None,
            ),
            history_row(
                41_000,
                StatusHistorySource::DaemonReachable,
                "",
                StatusHistoryState::Fail,
                StatusReasonCode::IpcError,
                None,
            ),
            history_row(
                42_000,
                StatusHistorySource::RuleExpiry,
                "temporary-browser",
                StatusHistoryState::Expired,
                StatusReasonCode::LifetimeExpired,
                None,
            ),
            history_row(
                41_500,
                StatusHistorySource::ListUpdate,
                "7",
                StatusHistoryState::Fail,
                StatusReasonCode::Timeout,
                Some(1),
            ),
            history_row(
                42_500,
                StatusHistorySource::ListUpdate,
                "7",
                StatusHistoryState::Fail,
                StatusReasonCode::Timeout,
                Some(2),
            ),
            history_row(
                43_000,
                StatusHistorySource::ListUpdate,
                "7",
                StatusHistoryState::Fail,
                StatusReasonCode::Timeout,
                Some(3),
            ),
        ]);
        let snapshot = collect_facts(
            FactCollectorInput {
                status_history: Some(&history),
                app_uptime_ms: Some(30_000),
                ..FactCollectorInput::default()
            },
            UnixMillis(50_000),
        );
        assert_eq!(
            snapshot
                .facts
                .iter()
                .find(|fact| fact.key.as_str() == "status.firewall.off_since_ms")
                .map(|fact| &fact.value),
            Some(&FactValue::TimestampUnixMs(40_000))
        );
        assert_eq!(
            snapshot
                .facts
                .iter()
                .find(|fact| fact.key.as_str() == "status.daemon.unreachable_since_ms")
                .map(|fact| &fact.value),
            Some(&FactValue::TimestampUnixMs(41_000))
        );
        assert!(
            snapshot.facts.iter().any(|fact| {
                fact.key.as_str() == "status.rules.expired_recent"
                    && fact.value == FactValue::TextList(vec!["temporary-browser".into()])
            }),
            "expired rule ids are exposed as a bounded text list"
        );
        for (key, value) in [
            ("status.list.7.consecutive_failures", FactValue::Integer(3)),
            (
                "status.list.7.last_failure_ms",
                FactValue::TimestampUnixMs(43_000),
            ),
            (
                "status.list.7.last_reason",
                FactValue::Text("timeout".into()),
            ),
        ] {
            assert!(
                snapshot
                    .facts
                    .iter()
                    .any(|fact| fact.key.as_str() == key && fact.value == value),
                "missing status fact {key}"
            );
        }
        assert!(
            snapshot.facts.iter().any(|fact| {
                fact.key.as_str() == "status.app.startup_grace"
                    && fact.value == FactValue::Boolean(true)
            }),
            "startup grace is exposed as a boolean fact"
        );
    }
}
