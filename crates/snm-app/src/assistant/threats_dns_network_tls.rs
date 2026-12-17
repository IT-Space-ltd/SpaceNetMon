use super::facts::{FactKey, FactMap, FactSnapshot, FactValue, UnixMillis};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::playbooks::playbook_reference_for_finding;
use super::review::ordered_findings;
use super::rules_policy::DeferredPolicyCard;
use super::thresholds::{
    ALLOW_LIST_SHORT_PATTERN_MAX_CHARS, CUSTOM_LIST_BAD_LINES_THRESHOLD,
    MANY_OPEN_SERVICE_PORTS_THRESHOLD, NEW_DEVICE_INVENTORY_WINDOW_MS,
    SHARED_ADDRESS_RECENT_WINDOW_MS, STALE_LIST_OLDER_THAN_MS,
};
use snm_core::filter::{DomainPatternKind, FilterRuleOrigin, parse_filter_list};
use std::collections::{BTreeMap, BTreeSet};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreatsDnsNetworkTlsEvaluation {
    pub findings: Vec<Finding>,
    pub deferred_cards: Vec<DeferredPolicyCard>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ThreatsDnsNetworkTlsContext<'a> {
    pub prior_first_seen: Option<&'a BTreeMap<StableKey, UnixMillis>>,
}

pub fn deferred_threats_dns_network_tls_cards() -> Vec<DeferredPolicyCard> {
    [
        (
            "PB-T01",
            &[
                "exact source list name for the matching numeric threat indicator",
                "exact per-application/IP count over a defined window",
                "cross-platform process attribution",
                "allowlist and low-confidence-list context",
            ][..],
        ),
        (
            "PB-T02",
            &[
                "exact per-domain count for the stated period beyond the bounded retained query log",
            ][..],
        ),
        (
            "PB-T04",
            &[
                "exact rolling one-hour count for one application and destination",
                "rolling window start/end evidence",
                "deliberate user block-rule/known-tracker context",
            ][..],
        ),
        (
            "PB-T05",
            &[
                "definitive first-ever network use by the application",
                "application install/update time for the suppression clause",
                "operating-system application identity context",
            ][..],
        ),
        (
            "PB-T06",
            &[
                "durable application-port usage history",
                "typed application known-profile context",
                "typed user-allowed-port context",
            ][..],
        ),
        (
            "PB-T07",
            &[
                "per-application connection/host timestamps inside a rolling ten-minute window",
                "typed browser/mail/sync-client identity context",
            ][..],
        ),
        (
            "PB-T08",
            &[
                "exact thirty-day application/destination history",
                "catalog destination/CDN/update-host profile membership",
                "typed trusted-or-known application state",
            ][..],
        ),
        (
            "PB-T09",
            &[
                "positive plaintext-protocol evidence",
                "local-network destination classification for the connection",
                "signed-updater application context",
            ][..],
        ),
        (
            "PB-T10",
            &[
                "exact source list name for the inbound matching threat indicator",
                "exact inbound attempt count in the review window",
                "list confidence and user allowlist context",
            ][..],
        ),
        (
            "PB-T11",
            &[
                "typed listening IP/port/protocol per application",
                "user known-server list",
            ][..],
        ),
        (
            "PB-T12",
            &[
                "previous score/band at the last review",
                "previous-score timestamp",
            ][..],
        ),
        (
            "PB-D02",
            &[
                "per-list consecutive update-failure count",
                "per-failure reason and attempt timestamps",
                "offline-during-failure evidence",
            ][..],
        ),
        (
            "PB-D03",
            &[
                "exact per-domain blocked count in the last 24 hours beyond the bounded retained query log",
            ][..],
        ),
        (
            "PB-D04",
            &[
                "positive process-attributed DNS-bypass evidence",
                "exact resolver used by the bypassing lookup",
                "whether bypass protection redirected that lookup",
            ][..],
        ),
        (
            "PB-D05",
            &[
                "verified fact that system DNS uses the app resolver",
                "plaintext-versus-encrypted state of the resolver actually in use",
                "user dismissal or network-required-DNS context",
            ][..],
        ),
        (
            "PB-D08",
            &[
                "per-resolver failure start time and duration",
                "proof of no answers for five minutes",
                "independent evidence that other network traffic works or the computer is offline",
            ][..],
        ),
        (
            "PB-L01",
            &[
                "system trust-store installation/trust state of the local CA",
                "inspection-enabled-since timestamp",
            ][..],
        ),
        (
            "PB-L02",
            &[
                "sensitive-category mapping for each domain",
                "proof that the domain is actually in inspected scope/state",
                "explicit user-confirmed inspection intent",
            ][..],
        ),
        (
            "PB-L03",
            &[
                "structured certificate-error kind per domain",
                "exact rolling one-hour certificate-error count",
            ][..],
        ),
    ]
    .into_iter()
    .filter_map(|(id, missing)| {
        let kind = FindingKind::new(id).ok()?;
        let playbook_id = playbook_reference_for_finding(&kind)?;
        Some(DeferredPolicyCard {
            playbook_id,
            missing_facts: missing.iter().copied().collect(),
        })
    })
    .collect()
}

pub fn evaluate_threats_dns_network_tls(
    snapshot: &FactSnapshot,
    context: ThreatsDnsNetworkTlsContext<'_>,
) -> ThreatsDnsNetworkTlsEvaluation {
    let mut findings = Vec::new();
    evaluate_low_scorecard_results(snapshot, &mut findings);
    evaluate_stale_lists(snapshot, &mut findings);
    evaluate_broad_allow_entries(snapshot, &mut findings);
    evaluate_custom_list_problems(snapshot, &mut findings);
    evaluate_new_network_devices(snapshot, &mut findings);
    evaluate_many_open_services(snapshot, &mut findings);
    evaluate_unmanaged_forwarded_devices(snapshot, &mut findings);
    evaluate_shared_addresses(snapshot, &mut findings);
    evaluate_unknown_vendor_devices(snapshot, &mut findings);

    let mut unique = BTreeMap::new();
    for mut finding in findings {
        let stable_key = finding.stable_key();
        if let Some(prior) = context
            .prior_first_seen
            .and_then(|prior| prior.get(&stable_key))
        {
            finding.first_seen = *prior;
        }
        unique.entry(stable_key).or_insert(finding);
    }

    ThreatsDnsNetworkTlsEvaluation {
        findings: ordered_findings(unique.into_values()),
        deferred_cards: deferred_threats_dns_network_tls_cards(),
    }
}

fn key(name: &str) -> Option<FactKey> {
    FactKey::new(name).ok()
}

fn put_fact(facts: &mut FactMap, name: &str, value: FactValue) {
    if let Some(key) = key(name) {
        facts.insert(key, value);
    }
}

fn make_finding(
    kind: &str,
    severity: Severity,
    subject_kind: SubjectKind,
    subject_id: impl Into<String>,
    facts: FactMap,
    observed_at: UnixMillis,
) -> Option<Finding> {
    let kind = FindingKind::new(kind).ok()?;
    let subject = Subject::new(subject_kind, subject_id).ok()?;
    let playbook = playbook_reference_for_finding(&kind)?;
    Some(Finding::new(
        kind,
        severity,
        subject,
        facts,
        observed_at,
        playbook,
    ))
}

fn singleton_value<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
    field: &str,
) -> Option<&'a FactValue> {
    let key = FactKey::new(format!("{collection}.status.{field}")).ok()?;
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

fn singleton_bool(snapshot: &FactSnapshot, collection: &str, field: &str) -> Option<bool> {
    match singleton_value(snapshot, collection, field) {
        Some(FactValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}

fn singleton_integer(snapshot: &FactSnapshot, collection: &str, field: &str) -> Option<i64> {
    match singleton_value(snapshot, collection, field) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

type ScopedFields<'a> = BTreeMap<&'a str, &'a FactValue>;

fn scoped_rows<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
) -> BTreeMap<&'a str, ScopedFields<'a>> {
    let prefix = format!("{collection}.");
    let mut rows = BTreeMap::new();
    for fact in &snapshot.facts {
        let key = fact.key.as_str();
        let Some(rest) = key.strip_prefix(&prefix) else {
            continue;
        };
        if rest.len() <= 33
            || !rest.as_bytes()[..32]
                .iter()
                .all(|byte| byte.is_ascii_hexdigit())
            || rest.as_bytes()[32] != b'.'
        {
            continue;
        }
        let scope = &rest[..32];
        let field = &rest[33..];
        if field.is_empty() {
            continue;
        }
        rows.entry(scope)
            .or_insert_with(BTreeMap::new)
            .insert(field, &fact.value);
    }
    rows
}

fn text_field<'a>(fields: &ScopedFields<'a>, name: &str) -> Option<&'a str> {
    match fields.get(name) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn bool_field(fields: &ScopedFields<'_>, name: &str) -> Option<bool> {
    match fields.get(name) {
        Some(FactValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}

fn integer_field(fields: &ScopedFields<'_>, name: &str) -> Option<i64> {
    match fields.get(name) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

fn text_list_field(fields: &ScopedFields<'_>, name: &str) -> Vec<String> {
    match fields.get(name) {
        Some(FactValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn integer_list_field(fields: &ScopedFields<'_>, name: &str) -> Vec<i64> {
    match fields.get(name) {
        Some(FactValue::IntegerList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn optional_text(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.eq_ignore_ascii_case("any")).then(|| value.to_string())
}

#[derive(Clone, Debug)]
struct CollectedScorecardItem {
    item_key: String,
    display: String,
    attention_score: i64,
    band: String,
    main_factor_id: String,
    main_reason: String,
    active_factor_count: i64,
    decision: i64,
}

fn collected_scorecard_items(snapshot: &FactSnapshot) -> Vec<CollectedScorecardItem> {
    let mut items = scoped_rows(snapshot, "scorecard_item")
        .into_values()
        .filter_map(|fields| {
            let item_key = text_field(&fields, "item_key")?.to_string();
            if item_key.is_empty() {
                return None;
            }
            let app = text_field(&fields, "app_display").unwrap_or_default();
            let destination = text_field(&fields, "destination_display").unwrap_or_default();
            let display = match (app.is_empty(), destination.is_empty()) {
                (false, false) => format!("{app} to {destination}"),
                (false, true) => app.to_string(),
                (true, false) => destination.to_string(),
                (true, true) => item_key.clone(),
            };
            Some(CollectedScorecardItem {
                item_key,
                display,
                attention_score: integer_field(&fields, "attention_score").unwrap_or(0),
                band: text_field(&fields, "band").unwrap_or_default().to_string(),
                main_factor_id: text_field(&fields, "main_factor_id")
                    .unwrap_or_default()
                    .to_string(),
                main_reason: text_field(&fields, "main_reason")
                    .unwrap_or_default()
                    .to_string(),
                active_factor_count: text_list_field(&fields, "active_factor_ids").len() as i64,
                decision: integer_field(&fields, "decision").unwrap_or(-1),
            })
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    items
}

fn scorecard_factor_titles(snapshot: &FactSnapshot) -> BTreeMap<String, String> {
    scoped_rows(snapshot, "scorecard_factor")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            let title = text_field(&fields, "title").unwrap_or(&id).to_string();
            (!id.is_empty()).then_some((id, title))
        })
        .collect()
}

fn evaluate_low_scorecard_results(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let factor_titles = scorecard_factor_titles(snapshot);
    for item in collected_scorecard_items(snapshot) {
        if item.band != "high_attention" || item.main_factor_id.is_empty() || item.decision == 0 {
            continue;
        }
        let factor = factor_titles
            .get(&item.main_factor_id)
            .cloned()
            .unwrap_or_else(|| item.main_factor_id.clone());
        let mut facts = FactMap::new();
        put_fact(&mut facts, "item", FactValue::Text(item.display));
        put_fact(
            &mut facts,
            "item_key",
            FactValue::Text(item.item_key.clone()),
        );
        put_fact(
            &mut facts,
            "score",
            FactValue::Integer(item.attention_score),
        );
        put_fact(&mut facts, "factor", FactValue::Text(factor));
        put_fact(
            &mut facts,
            "main_factor_id",
            FactValue::Text(item.main_factor_id),
        );
        put_fact(&mut facts, "main_reason", FactValue::Text(item.main_reason));
        put_fact(
            &mut facts,
            "active_factor_count",
            FactValue::Integer(item.active_factor_count),
        );
        put_fact(&mut facts, "decision", FactValue::Integer(item.decision));
        put_fact(
            &mut facts,
            "poor_band_mapped_to_high_attention",
            FactValue::Boolean(true),
        );
        if let Some(finding) = make_finding(
            "PB-T03",
            Severity::Medium,
            SubjectKind::App,
            item.item_key,
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedAdblockList {
    list_id: i64,
    name: String,
    category: String,
    enabled: bool,
    unsupported_lines: i64,
    domain_rules: i64,
    network_rules: i64,
    updated_unix_ms: i64,
}

fn collected_adblock_lists(snapshot: &FactSnapshot) -> Vec<CollectedAdblockList> {
    let mut lists = scoped_rows(snapshot, "adblock_list")
        .into_values()
        .filter_map(|fields| {
            let list_id = integer_field(&fields, "list_id")?;
            Some(CollectedAdblockList {
                list_id,
                name: text_field(&fields, "display")
                    .or_else(|| text_field(&fields, "name"))
                    .unwrap_or_default()
                    .to_string(),
                category: text_field(&fields, "category")
                    .unwrap_or_default()
                    .to_string(),
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                unsupported_lines: integer_field(&fields, "unsupported_lines").unwrap_or(0),
                domain_rules: integer_field(&fields, "domain_rules").unwrap_or(0),
                network_rules: integer_field(&fields, "network_rules").unwrap_or(0),
                updated_unix_ms: integer_field(&fields, "updated").unwrap_or(0),
            })
        })
        .collect::<Vec<_>>();
    lists.sort_by(|left, right| left.list_id.cmp(&right.list_id));
    lists
}

fn evaluate_stale_lists(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for list in collected_adblock_lists(snapshot) {
        if !list.enabled {
            continue;
        }
        let age_ms = snapshot.collected_at.0.saturating_sub(list.updated_unix_ms);
        if age_ms <= STALE_LIST_OLDER_THAN_MS {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "list_name", FactValue::Text(list.name));
        put_fact(&mut facts, "list_id", FactValue::Integer(list.list_id));
        put_fact(&mut facts, "days", FactValue::Integer(age_ms / DAY_MS));
        put_fact(
            &mut facts,
            "updated",
            FactValue::TimestampUnixMs(list.updated_unix_ms),
        );
        put_fact(
            &mut facts,
            "automatic_update_preference_available",
            FactValue::Boolean(false),
        );
        if let Some(finding) = make_finding(
            "PB-D01",
            Severity::Low,
            SubjectKind::List,
            format!("adblock-list:{}", list.list_id),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedAllowEntry {
    line_number: i64,
    raw: String,
    normalized: String,
}

fn collected_allow_entries(snapshot: &FactSnapshot) -> Vec<CollectedAllowEntry> {
    let mut entries = scoped_rows(snapshot, "adblock_allow_entry")
        .into_values()
        .filter_map(|fields| {
            let raw = text_field(&fields, "raw")?.to_string();
            Some(CollectedAllowEntry {
                line_number: integer_field(&fields, "line_number").unwrap_or(0),
                normalized: text_field(&fields, "normalized")
                    .unwrap_or_default()
                    .to_string(),
                raw,
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| {
        left.line_number
            .cmp(&right.line_number)
            .then_with(|| left.normalized.cmp(&right.normalized))
    });
    entries
}

fn broad_suffix_assessment(raw: &str) -> Option<(String, &'static str)> {
    let parsed = parse_filter_list(raw, 0, FilterRuleOrigin::Personal);
    let single_full_domain = parsed.domain_rules.len() == 1 && !raw.contains('*');
    let mut assessments = Vec::new();
    for rule in parsed.domain_rules {
        if rule.kind != DomainPatternKind::DomainSuffix {
            continue;
        }
        let label_count = rule
            .name
            .split('.')
            .filter(|label| !label.is_empty())
            .count();
        if label_count == 1 {
            assessments.push((rule.name.clone(), "single_label_suffix"));
        } else if !single_full_domain
            && rule.name.chars().count() <= ALLOW_LIST_SHORT_PATTERN_MAX_CHARS
        {
            assessments.push((rule.name.clone(), "very_short_suffix"));
        }
    }
    assessments.sort();
    assessments.into_iter().next()
}

fn evaluate_broad_allow_entries(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for entry in collected_allow_entries(snapshot) {
        let Some((effective_pattern, broad_reason)) = broad_suffix_assessment(&entry.raw) else {
            continue;
        };
        let mut facts = FactMap::new();
        put_fact(&mut facts, "pattern", FactValue::Text(entry.raw.clone()));
        put_fact(
            &mut facts,
            "effective_pattern",
            FactValue::Text(effective_pattern.clone()),
        );
        put_fact(
            &mut facts,
            "line_number",
            FactValue::Integer(entry.line_number),
        );
        put_fact(
            &mut facts,
            "broad_reason",
            FactValue::Text(broad_reason.to_string()),
        );
        put_fact(
            &mut facts,
            "parser_effective_suffix_only",
            FactValue::Boolean(true),
        );
        put_fact(
            &mut facts,
            "short_pattern_max_chars",
            FactValue::Integer(ALLOW_LIST_SHORT_PATTERN_MAX_CHARS as i64),
        );
        if let Some(finding) = make_finding(
            "PB-D06",
            Severity::Medium,
            SubjectKind::Domain,
            format!("allow-pattern:{effective_pattern}"),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_custom_list_problems(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for list in collected_adblock_lists(snapshot) {
        let list_is_empty =
            list.domain_rules == 0 && list.network_rules == 0 && list.unsupported_lines == 0;
        if !list.category.eq_ignore_ascii_case("custom")
            || list.unsupported_lines <= CUSTOM_LIST_BAD_LINES_THRESHOLD
            || list_is_empty
        {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "list_name", FactValue::Text(list.name));
        put_fact(&mut facts, "list_id", FactValue::Integer(list.list_id));
        put_fact(
            &mut facts,
            "bad_lines",
            FactValue::Integer(list.unsupported_lines),
        );
        put_fact(
            &mut facts,
            "category",
            FactValue::Text(list.category.clone()),
        );
        put_fact(&mut facts, "enabled", FactValue::Boolean(list.enabled));
        if let Some(finding) = make_finding(
            "PB-D07",
            Severity::Low,
            SubjectKind::List,
            format!("adblock-list:{}", list.list_id),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedNetworkDevice {
    id: String,
    display: String,
    mac: String,
    ipv4_addresses: Vec<String>,
    ipv6_addresses: Vec<String>,
    vendor: String,
    kind: String,
    user_kind: String,
    user_label: String,
    open_ports: Vec<i64>,
    open_port_count: i64,
    first_seen_unix_ms: i64,
    last_seen_unix_ms: i64,
    online: bool,
}

impl CollectedNetworkDevice {
    fn addresses(&self) -> Vec<String> {
        self.ipv4_addresses
            .iter()
            .chain(self.ipv6_addresses.iter())
            .cloned()
            .collect()
    }

    fn display_or_id(&self) -> String {
        if self.display.is_empty() {
            self.id.clone()
        } else {
            self.display.clone()
        }
    }
}

fn collected_network_devices(snapshot: &FactSnapshot) -> Vec<CollectedNetworkDevice> {
    let mut devices = scoped_rows(snapshot, "network_device")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            if id.is_empty() {
                return None;
            }
            Some(CollectedNetworkDevice {
                id: id.clone(),
                display: text_field(&fields, "display").unwrap_or(&id).to_string(),
                mac: text_field(&fields, "mac").unwrap_or_default().to_string(),
                ipv4_addresses: text_list_field(&fields, "ipv4_addresses"),
                ipv6_addresses: text_list_field(&fields, "ipv6_addresses"),
                vendor: text_field(&fields, "vendor")
                    .unwrap_or_default()
                    .to_string(),
                kind: text_field(&fields, "kind").unwrap_or_default().to_string(),
                user_kind: text_field(&fields, "user_kind")
                    .unwrap_or_default()
                    .to_string(),
                user_label: text_field(&fields, "user_label")
                    .unwrap_or_default()
                    .to_string(),
                open_ports: integer_list_field(&fields, "open_ports"),
                open_port_count: integer_field(&fields, "open_port_count").unwrap_or(0),
                first_seen_unix_ms: integer_field(&fields, "first_seen").unwrap_or(0),
                last_seen_unix_ms: integer_field(&fields, "last_seen").unwrap_or(0),
                online: bool_field(&fields, "online").unwrap_or(false),
            })
        })
        .collect::<Vec<_>>();
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    devices
}

fn first_address(device: &CollectedNetworkDevice) -> String {
    device
        .ipv4_addresses
        .first()
        .or_else(|| device.ipv6_addresses.first())
        .cloned()
        .unwrap_or_default()
}

fn evaluate_new_network_devices(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for device in collected_network_devices(snapshot) {
        if device.id == crate::network::THIS_COMPUTER_ID
            || device.first_seen_unix_ms <= 0
            || device.first_seen_unix_ms > snapshot.collected_at.0
        {
            continue;
        }
        let age_ms = snapshot
            .collected_at
            .0
            .saturating_sub(device.first_seen_unix_ms);
        if age_ms > NEW_DEVICE_INVENTORY_WINDOW_MS {
            continue;
        }
        let vendor = if device.vendor.is_empty() {
            "unknown".to_string()
        } else {
            device.vendor.clone()
        };
        let mut facts = FactMap::new();
        put_fact(
            &mut facts,
            "device_name",
            FactValue::Text(device.display_or_id()),
        );
        put_fact(&mut facts, "device_id", FactValue::Text(device.id.clone()));
        put_fact(&mut facts, "ip", FactValue::Text(first_address(&device)));
        put_fact(&mut facts, "vendor", FactValue::Text(vendor));
        put_fact(
            &mut facts,
            "first_seen",
            FactValue::TimestampUnixMs(device.first_seen_unix_ms),
        );
        put_fact(
            &mut facts,
            "inventory_first_seen_only",
            FactValue::Boolean(true),
        );
        put_fact(
            &mut facts,
            "approval_under_other_address_available",
            FactValue::Boolean(false),
        );
        put_fact(
            &mut facts,
            "new_device_window_hours",
            FactValue::Integer(NEW_DEVICE_INVENTORY_WINDOW_MS / (60 * 60 * 1000)),
        );
        if let Some(finding) = make_finding(
            "PB-N01",
            Severity::Medium,
            SubjectKind::Device,
            device.id.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_many_open_services(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for device in collected_network_devices(snapshot) {
        let user_marked_infrastructure = matches!(device.user_kind.as_str(), "router" | "nas");
        if device.id == crate::network::THIS_COMPUTER_ID
            || device.open_port_count <= MANY_OPEN_SERVICE_PORTS_THRESHOLD
            || user_marked_infrastructure
        {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(
            &mut facts,
            "device_name",
            FactValue::Text(device.display_or_id()),
        );
        put_fact(&mut facts, "device_id", FactValue::Text(device.id.clone()));
        put_fact(
            &mut facts,
            "count",
            FactValue::Integer(device.open_port_count),
        );
        put_fact(
            &mut facts,
            "open_ports",
            FactValue::IntegerList(device.open_ports.clone()),
        );
        put_fact(
            &mut facts,
            "automatic_kind",
            FactValue::Text(device.kind.clone()),
        );
        put_fact(
            &mut facts,
            "user_kind",
            FactValue::Text(device.user_kind.clone()),
        );
        put_fact(
            &mut facts,
            "scan_coverage_unknown",
            FactValue::Boolean(true),
        );
        put_fact(
            &mut facts,
            "server_user_kind_available",
            FactValue::Boolean(false),
        );
        if let Some(finding) = make_finding(
            "PB-N02",
            Severity::Medium,
            SubjectKind::Device,
            device.id.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedForwardedRule {
    enabled: bool,
    device_mac: Option<String>,
    device_ips: Vec<String>,
    match_by: String,
    expiry: String,
}

fn collected_forwarded_rules(snapshot: &FactSnapshot) -> Vec<CollectedForwardedRule> {
    scoped_rows(snapshot, "forwarded_device_rule")
        .into_values()
        .filter_map(|fields| {
            text_field(&fields, "id")?;
            Some(CollectedForwardedRule {
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                device_mac: optional_text(text_field(&fields, "device_mac").unwrap_or_default())
                    .map(|value| crate::network::normalize_mac(&value)),
                device_ips: text_list_field(&fields, "device_ips"),
                match_by: text_field(&fields, "match_by").unwrap_or("ip").to_string(),
                expiry: text_field(&fields, "expiry").unwrap_or("never").to_string(),
            })
        })
        .collect()
}

fn forwarded_rule_active(rule: &CollectedForwardedRule, now: UnixMillis) -> bool {
    if !rule.enabled {
        return false;
    }
    if let Some(unix_ms) = rule.expiry.strip_prefix("at:") {
        return unix_ms.parse::<i64>().is_ok_and(|expiry| expiry > now.0);
    }
    matches!(rule.expiry.as_str(), "never" | "until_reboot")
}

fn same_ip_text(left: &str, right: &str) -> bool {
    match (
        left.trim().parse::<std::net::IpAddr>(),
        right.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => left.trim().eq_ignore_ascii_case(right.trim()),
    }
}

fn ip_list_contains(values: &[String], address: &str) -> bool {
    values.iter().any(|value| same_ip_text(value, address))
}

fn forwarded_rule_covers(
    rule: &CollectedForwardedRule,
    address: &str,
    device: Option<&CollectedNetworkDevice>,
    now: UnixMillis,
) -> bool {
    if !forwarded_rule_active(rule, now) {
        return false;
    }
    match rule.match_by.as_str() {
        "mac" => device.is_some_and(|device| {
            let mac = crate::network::normalize_mac(&device.mac);
            !mac.is_empty() && rule.device_mac.as_deref() == Some(mac.as_str())
        }),
        _ => ip_list_contains(&rule.device_ips, address),
    }
}

fn forwarded_sources(snapshot: &FactSnapshot) -> BTreeSet<(String, String)> {
    let mut sources = BTreeSet::new();
    for collection in ["forwarded_talker", "forwarded_observation"] {
        for fields in scoped_rows(snapshot, collection).into_values() {
            let address = text_field(&fields, "address").unwrap_or_default();
            let family = text_field(&fields, "family").unwrap_or_default();
            if !address.is_empty() {
                sources.insert((family.to_string(), address.to_string()));
            }
        }
    }
    sources
}

fn evaluate_unmanaged_forwarded_devices(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let forwarding_enabled =
        singleton_bool(snapshot, "firewall", "forwarding_enabled").unwrap_or(false);
    let forwarded_rule_inventory_complete =
        singleton_integer(snapshot, "firewall", "forwarded_rule_rows_truncated") == Some(0);
    let network_device_inventory_complete =
        singleton_integer(snapshot, "network", "device_rows_truncated") == Some(0);
    if !forwarding_enabled || !forwarded_rule_inventory_complete {
        return;
    }
    let devices = collected_network_devices(snapshot);
    let rules = collected_forwarded_rules(snapshot);
    let forwarded_set_full =
        singleton_bool(snapshot, "firewall", "forwarding_top_talker_set_full").unwrap_or(false);
    let possible_uncorrelated_mac_rule = !network_device_inventory_complete
        && rules.iter().any(|rule| {
            rule.match_by == "mac"
                && rule.device_mac.is_some()
                && forwarded_rule_active(rule, snapshot.collected_at)
        });
    for (family, address) in forwarded_sources(snapshot) {
        let device = devices
            .iter()
            .find(|device| ip_list_contains(&device.addresses(), &address));
        if rules
            .iter()
            .any(|rule| forwarded_rule_covers(rule, &address, device, snapshot.collected_at))
            || possible_uncorrelated_mac_rule
        {
            continue;
        }
        let subject_id = device.map_or_else(
            || format!("forwarded:{family}:{address}"),
            |device| device.id.clone(),
        );
        let device_name = device.map_or_else(|| address.clone(), |device| device.display_or_id());
        let mut facts = FactMap::new();
        put_fact(&mut facts, "device_name", FactValue::Text(device_name));
        put_fact(&mut facts, "address", FactValue::Text(address));
        put_fact(&mut facts, "family", FactValue::Text(family));
        put_fact(
            &mut facts,
            "in_network_inventory",
            FactValue::Boolean(device.is_some()),
        );
        put_fact(
            &mut facts,
            "bounded_forwarded_evidence",
            FactValue::Boolean(true),
        );
        put_fact(
            &mut facts,
            "forwarded_talker_set_full",
            FactValue::Boolean(forwarded_set_full),
        );
        if let Some(finding) = make_finding(
            "PB-N03",
            Severity::Medium,
            SubjectKind::Device,
            subject_id,
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn canonical_address(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(address) = trimmed.parse::<std::net::IpAddr>() {
        Some(address.to_string())
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn usable_normalized_mac(device: &CollectedNetworkDevice) -> String {
    let mac = crate::network::normalize_mac(&device.mac);
    if crate::network::mac_is_usable(&mac) {
        mac
    } else {
        String::new()
    }
}

fn evaluate_shared_addresses(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let devices = collected_network_devices(snapshot);
    for (left_index, left) in devices.iter().enumerate() {
        let left_mac = usable_normalized_mac(left);
        if left_mac.is_empty() {
            continue;
        }
        for right in devices.iter().skip(left_index + 1) {
            let right_mac = usable_normalized_mac(right);
            if right_mac.is_empty() || right_mac == left_mac || !left.online || !right.online {
                continue;
            }
            let left_seen_ms = snapshot
                .collected_at
                .0
                .saturating_sub(left.last_seen_unix_ms);
            let right_seen_ms = snapshot
                .collected_at
                .0
                .saturating_sub(right.last_seen_unix_ms);
            if left.last_seen_unix_ms <= 0
                || right.last_seen_unix_ms <= 0
                || left_seen_ms > SHARED_ADDRESS_RECENT_WINDOW_MS
                || right_seen_ms > SHARED_ADDRESS_RECENT_WINDOW_MS
            {
                continue;
            }
            let left_addresses = left
                .addresses()
                .iter()
                .filter_map(|address| canonical_address(address))
                .collect::<BTreeSet<_>>();
            let right_addresses = right
                .addresses()
                .iter()
                .filter_map(|address| canonical_address(address))
                .collect::<BTreeSet<_>>();
            for address in left_addresses.intersection(&right_addresses) {
                let (first, second) = if left.id <= right.id {
                    (left, right)
                } else {
                    (right, left)
                };
                let mut facts = FactMap::new();
                put_fact(&mut facts, "ip", FactValue::Text(address.clone()));
                put_fact(
                    &mut facts,
                    "device_name",
                    FactValue::Text(first.display_or_id()),
                );
                put_fact(
                    &mut facts,
                    "other_device_name",
                    FactValue::Text(second.display_or_id()),
                );
                put_fact(&mut facts, "device_id", FactValue::Text(first.id.clone()));
                put_fact(
                    &mut facts,
                    "other_device_id",
                    FactValue::Text(second.id.clone()),
                );
                put_fact(
                    &mut facts,
                    "requires_both_online_and_recent",
                    FactValue::Boolean(true),
                );
                put_fact(
                    &mut facts,
                    "simultaneous_use_evidence_is_conservative",
                    FactValue::Boolean(true),
                );
                if let Some(finding) = make_finding(
                    "PB-N04",
                    Severity::Medium,
                    SubjectKind::Device,
                    format!("address-conflict:{}:{}:{}", address, first.id, second.id),
                    facts,
                    snapshot.collected_at,
                ) {
                    findings.push(finding);
                }
            }
        }
    }
}

fn evaluate_unknown_vendor_devices(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    for device in collected_network_devices(snapshot) {
        let mac = usable_normalized_mac(&device);
        if device.id == crate::network::THIS_COMPUTER_ID
            || mac.is_empty()
            || device.vendor.trim().eq_ignore_ascii_case("private address")
            || !device.vendor.trim().is_empty()
            || !device.user_label.trim().is_empty()
        {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(
            &mut facts,
            "device_name",
            FactValue::Text(device.display_or_id()),
        );
        put_fact(&mut facts, "device_id", FactValue::Text(device.id.clone()));
        put_fact(&mut facts, "mac", FactValue::Text(mac));
        put_fact(&mut facts, "private_address", FactValue::Boolean(false));
        put_fact(&mut facts, "has_user_label", FactValue::Boolean(false));
        if let Some(finding) = make_finding(
            "PB-N05",
            Severity::Low,
            SubjectKind::Device,
            device.id.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::{FactCollectorInput, collect_facts};
    use crate::network::{NetworkDevice, NetworkInventory};
    use crate::scorecard::{
        FactorHit, PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreResult, ScoredItem,
    };
    use snm_core::{AdblockListInfo, AdblockStatus, FirewallDaemonStatus, ForwardedDeviceRule};

    const NOW: i64 = 100 * DAY_MS;
    const NOW_U64: u64 = NOW as u64;

    fn fact_text(finding: &Finding, name: &str) -> Option<String> {
        let key = FactKey::new(name).ok()?;
        match finding.facts.get(&key) {
            Some(FactValue::Text(value)) => Some(value.clone()),
            _ => None,
        }
    }

    fn fact_bool(finding: &Finding, name: &str) -> Option<bool> {
        let key = FactKey::new(name).ok()?;
        match finding.facts.get(&key) {
            Some(FactValue::Boolean(value)) => Some(*value),
            _ => None,
        }
    }

    fn fact_integer(finding: &Finding, name: &str) -> Option<i64> {
        let key = FactKey::new(name).ok()?;
        match finding.facts.get(&key) {
            Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
            _ => None,
        }
    }

    fn finding<'a>(
        evaluation: &'a ThreatsDnsNetworkTlsEvaluation,
        kind: &str,
    ) -> Option<&'a Finding> {
        evaluation
            .findings
            .iter()
            .find(|finding| finding.kind.as_str() == kind)
    }

    fn evaluate_snapshot(snapshot: &FactSnapshot) -> ThreatsDnsNetworkTlsEvaluation {
        evaluate_threats_dns_network_tls(snapshot, ThreatsDnsNetworkTlsContext::default())
    }

    fn adblock_status(lists: Vec<AdblockListInfo>, personal_allow_content: &str) -> AdblockStatus {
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
            lists,
            stats: snm_core::AdblockStats::default(),
            recent_queries: Vec::new(),
            personal_allow_content: personal_allow_content.into(),
            personal_block_content: String::new(),
            last_error: None,
        }
    }

    fn adblock_list(
        list_id: u32,
        category: &str,
        enabled: bool,
        updated_unix_ms: u64,
        unsupported_lines: u32,
    ) -> AdblockListInfo {
        AdblockListInfo {
            list_id,
            name: format!("List {list_id}"),
            license: "CC0".into(),
            category: category.into(),
            enabled,
            url: Some("https://example.com/list.txt".into()),
            domain_rules: 10,
            network_rules: 0,
            unsupported_lines,
            updated_unix_ms,
        }
    }

    fn evaluate_adblock(status: &AdblockStatus) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                adblock_status: Some(status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    fn scored_item(band: ScoreBand, decision: i32, hits: Vec<FactorHit>) -> ScoredItem {
        ScoredItem {
            item_key: "risky.app|bad.example".into(),
            app_key: "risky.app".into(),
            host_key: "bad.example".into(),
            app_name: "Risky App".into(),
            exe: "/opt/risky".into(),
            destination: "bad.example".into(),
            remote_ip: "192.0.2.99".into(),
            proto: "tcp".into(),
            ports: vec![443],
            country: "US".into(),
            asn: "Example ASN".into(),
            service: "https".into(),
            first_seen: NOW / 1000 - 100,
            last_seen: NOW / 1000,
            conn: crate::models::Connection::default(),
            result: ScoreResult {
                rule_score: 70,
                attention_score: 70,
                band,
                hits,
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: "ready".into(),
            decision,
            suggestion: String::new(),
            features: [0.0; PREFERENCE_FEATURE_COUNT],
        }
    }

    fn factor_hit(id: &'static str, points: i32) -> FactorHit {
        FactorHit {
            id,
            points,
            text: format!("factor {id}"),
            link: None,
            inactive: false,
        }
    }

    fn evaluate_scorecard(items: &[ScoredItem]) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(items),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    #[test]
    fn low_scorecard_positive_negative_and_trusted_not_when() {
        let item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        let low = finding(&evaluation, "PB-T03").expect("high-attention item fires");
        assert_eq!(low.severity, Severity::Medium);
        assert_eq!(
            fact_text(low, "item"),
            Some("Risky App to bad.example".into())
        );
        assert_eq!(fact_integer(low, "score"), Some(70));
        assert_eq!(
            fact_text(low, "factor"),
            Some("New destination for this application".into())
        );

        let review = scored_item(ScoreBand::Review, -1, vec![factor_hit("S04", 30)]);
        assert!(finding(&evaluate_scorecard(&[review]), "PB-T03").is_none());

        let trusted = scored_item(ScoreBand::HighAttention, 0, vec![factor_hit("S04", 70)]);
        assert!(
            finding(&evaluate_scorecard(&[trusted]), "PB-T03").is_none(),
            "an explicit looks-fine decision implements the trusted not_when clause"
        );

        let no_main_factor = scored_item(ScoreBand::HighAttention, -1, Vec::new());
        assert!(finding(&evaluate_scorecard(&[no_main_factor]), "PB-T03").is_none());
    }

    #[test]
    fn low_scorecard_prior_first_seen_is_reused() {
        let item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
        let items = [item];
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(&items),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let first = evaluate_snapshot(&snapshot);
        let low = finding(&first, "PB-T03").expect("finding exists");
        let prior_seen = UnixMillis(1234);
        let prior = BTreeMap::from([(low.stable_key(), prior_seen)]);
        let with_prior = evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                prior_first_seen: Some(&prior),
            },
        );
        assert_eq!(
            finding(&with_prior, "PB-T03")
                .expect("finding remains")
                .first_seen,
            prior_seen
        );
    }

    #[test]
    fn stale_list_positive_boundary_and_disabled_negative() {
        let stale = adblock_list(
            7,
            "Ads",
            true,
            NOW_U64 - STALE_LIST_OLDER_THAN_MS as u64 - 1,
            0,
        );
        let status = adblock_status(vec![stale], "");
        let evaluation = evaluate_adblock(&status);
        let stale_finding = finding(&evaluation, "PB-D01").expect("older than 14 days fires");
        assert_eq!(fact_text(stale_finding, "list_name"), Some("List 7".into()));
        assert_eq!(fact_integer(stale_finding, "days"), Some(14));
        assert_eq!(
            fact_bool(stale_finding, "automatic_update_preference_available"),
            Some(false),
            "the missing per-list automatic-update intent is explicit rather than inferred"
        );

        for (enabled, age_adjustment, label) in [
            (
                true,
                0_i64,
                "exactly 14 days is not older than the threshold",
            ),
            (true, 24 * 60 * 60 * 1000, "a fresh list does not fire"),
            (false, -1_i64, "a disabled stale list does not fire"),
        ] {
            let updated = (NOW_U64 as i64 - STALE_LIST_OLDER_THAN_MS + age_adjustment) as u64;
            let list = adblock_list(8, "Ads", enabled, updated, 0);
            let status = adblock_status(vec![list], "");
            assert!(
                finding(&evaluate_adblock(&status), "PB-D01").is_none(),
                "{label}"
            );
        }
    }

    #[test]
    fn broad_allow_positive_negative_and_full_domain_not_when() {
        let status = adblock_status(Vec::new(), "*.x.io\nx.io\nexample.com\n0.0.0.0 a.io\n");
        let evaluation = evaluate_adblock(&status);
        let broad = finding(&evaluation, "PB-D06").expect("short wildcard suffix fires");
        assert_eq!(fact_text(broad, "pattern"), Some("*.x.io".into()));
        assert_eq!(fact_text(broad, "effective_pattern"), Some("x.io".into()));
        assert_eq!(
            evaluation
                .findings
                .iter()
                .filter(|item| item.kind.as_str() == "PB-D06")
                .count(),
            1,
            "plain x.io is a single full domain and the hosts-file exact entry is not a broad suffix"
        );
        assert!(broad_suffix_assessment("x.io").is_none());
        assert!(broad_suffix_assessment("example.com").is_none());
        assert!(broad_suffix_assessment("not a supported domain entry").is_none());
    }

    #[test]
    fn custom_list_problems_positive_boundary_category_and_empty_not_when() {
        let broken = adblock_list(9, "Custom", true, NOW_U64, 6);
        let status = adblock_status(vec![broken], "");
        let evaluation = evaluate_adblock(&status);
        let broken_finding =
            finding(&evaluation, "PB-D07").expect("more than five bad lines fires");
        assert_eq!(fact_integer(broken_finding, "bad_lines"), Some(6));

        for (category, bad_lines, label) in [
            (
                "Custom",
                5,
                "exactly five bad lines does not exceed the threshold",
            ),
            ("Ads", 6, "a non-custom list is outside this card"),
            ("Custom", 0, "an empty/readable custom list does not fire"),
        ] {
            let list = adblock_list(10, category, true, NOW_U64, bad_lines);
            let status = adblock_status(vec![list], "");
            assert!(
                finding(&evaluate_adblock(&status), "PB-D07").is_none(),
                "{label}"
            );
        }
    }

    fn network_device(id: &str, mac: &str, ip: &str) -> NetworkDevice {
        NetworkDevice {
            id: id.into(),
            ipv4_addresses: vec![ip.into()],
            mac: mac.into(),
            vendor: "Example Vendor".into(),
            hostname: format!("{id}.lan"),
            first_seen: NOW / 1000 - 48 * 60 * 60,
            last_seen: NOW / 1000 - 10,
            online: true,
            ..NetworkDevice::default()
        }
    }

    fn inventory(devices: Vec<NetworkDevice>) -> NetworkInventory {
        let observed_ids = devices.iter().map(|device| device.id.clone()).collect();
        NetworkInventory {
            devices,
            observed_ids,
            ..NetworkInventory::default()
        }
    }

    fn evaluate_inventory(inventory: &NetworkInventory) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                network_inventory: Some(inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    #[test]
    fn new_device_positive_negative_and_prior_address_not_when() {
        let mut recent = network_device("mac:02:00:00:00:00:01", "02:00:00:00:00:01", "192.0.2.11");
        recent.first_seen = (NOW - 60 * 60 * 1000) / 1000;
        let recent_inventory = inventory(vec![recent]);
        let evaluation = evaluate_inventory(&recent_inventory);
        let new = finding(&evaluation, "PB-N01").expect("recent inventory first-seen fires");
        assert_eq!(fact_text(new, "ip"), Some("192.0.2.11".into()));
        assert_eq!(fact_text(new, "vendor"), Some("Example Vendor".into()));

        let mut old = network_device("mac:02:00:00:00:00:02", "02:00:00:00:00:02", "192.0.2.12");
        old.first_seen = (NOW - NEW_DEVICE_INVENTORY_WINDOW_MS - 1) / 1000;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![old])), "PB-N01").is_none(),
            "an old inventory first-seen, including a device approved under an earlier address, does not fire"
        );

        let mut computer = network_device(
            crate::network::THIS_COMPUTER_ID,
            "02:00:00:00:00:03",
            "192.0.2.13",
        );
        computer.first_seen = (NOW - 60 * 1000) / 1000;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![computer])), "PB-N01").is_none(),
            "this computer is not a newly joined network device"
        );
    }

    #[test]
    fn many_open_services_positive_boundary_and_user_kind_not_when() {
        let mut many = network_device("mac:02:00:00:00:00:11", "02:00:00:00:00:11", "192.0.2.21");
        many.open_ports = vec![22, 80, 443, 631, 5000, 9000];
        let evaluation = evaluate_inventory(&inventory(vec![many]));
        let open = finding(&evaluation, "PB-N02").expect("more than five open ports fires");
        assert_eq!(fact_integer(open, "count"), Some(6));

        let mut boundary =
            network_device("mac:02:00:00:00:00:12", "02:00:00:00:00:12", "192.0.2.22");
        boundary.open_ports = vec![22, 80, 443, 631, 5000];
        assert!(
            finding(&evaluate_inventory(&inventory(vec![boundary])), "PB-N02").is_none(),
            "exactly five open service ports does not exceed the threshold"
        );

        for kind in [
            crate::network::DeviceKind::Router,
            crate::network::DeviceKind::Nas,
        ] {
            let mut infrastructure =
                network_device("mac:02:00:00:00:00:13", "02:00:00:00:00:13", "192.0.2.23");
            infrastructure.open_ports = vec![22, 80, 443, 631, 5000, 9000];
            infrastructure.user_kind = Some(kind);
            assert!(
                finding(
                    &evaluate_inventory(&inventory(vec![infrastructure])),
                    "PB-N02"
                )
                .is_none(),
                "a user-marked router/NAS implements the not_when clause"
            );
        }
    }

    fn forwarded_status(device_rules: Vec<ForwardedDeviceRule>) -> FirewallDaemonStatus {
        let mut status = FirewallDaemonStatus {
            enabled: true,
            active: true,
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            ..FirewallDaemonStatus::default()
        };
        status.forwarding.enabled = true;
        status.forwarding.device_rules = device_rules;
        status.forwarding_traffic.available = true;
        status.forwarding_traffic.top_talkers = vec![snm_core::ForwardedDeviceTrafficCounter {
            address: "192.168.1.20".into(),
            family: "ipv4".into(),
            packets: 3,
            bytes: 300,
            expires_seconds: 60,
        }];
        status
    }

    fn evaluate_forwarded(
        status: &FirewallDaemonStatus,
        inventory: &NetworkInventory,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(status),
                network_inventory: Some(inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    #[test]
    fn unmanaged_forwarded_device_positive_covered_negative_and_forwarding_not_when() {
        let inventory = inventory(Vec::new());
        let evaluation = evaluate_forwarded(&forwarded_status(Vec::new()), &inventory);
        let unmanaged = finding(&evaluation, "PB-N03").expect("uncovered forwarded device fires");
        assert_eq!(
            fact_text(unmanaged, "device_name"),
            Some("192.168.1.20".into())
        );

        let covered_rule = ForwardedDeviceRule {
            id: "device-rule".into(),
            device_ips: vec!["192.168.1.20".into()],
            enabled: true,
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            ..ForwardedDeviceRule::default()
        };
        assert!(
            finding(
                &evaluate_forwarded(&forwarded_status(vec![covered_rule]), &inventory),
                "PB-N03"
            )
            .is_none(),
            "an enabled exact-IP managed-device rule covers the forwarded source"
        );

        let mut off = forwarded_status(Vec::new());
        off.forwarding.enabled = false;
        assert!(
            finding(&evaluate_forwarded(&off, &inventory), "PB-N03").is_none(),
            "forwarding off implements the card not_when clause"
        );

        let truncated_status = forwarded_status(Vec::new());
        let mut snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&truncated_status),
                network_inventory: Some(&inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let truncated_key = FactKey::new("firewall.status.forwarded_rule_rows_truncated")
            .expect("valid truncation key");
        for fact in &mut snapshot.facts {
            if fact.key == truncated_key {
                fact.value = FactValue::Integer(1);
            }
        }
        assert!(
            finding(&evaluate_snapshot(&snapshot), "PB-N03").is_none(),
            "a truncated managed-rule inventory cannot prove that the device is unmanaged"
        );
    }

    #[test]
    fn unmanaged_forwarded_subject_case_merges_with_rules_policy_card() {
        let status = forwarded_status(Vec::new());
        let inventory = inventory(Vec::new());
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                network_inventory: Some(&inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let network_evaluation = evaluate_snapshot(&snapshot);
        let rules_evaluation = crate::assistant::rules_policy::evaluate_rules_policy(
            &snapshot,
            crate::assistant::rules_policy::RulesPolicyContext::default(),
        );
        let cases = crate::assistant::review::review_cases(
            network_evaluation
                .findings
                .into_iter()
                .chain(rules_evaluation.findings),
        )
        .expect("same forwarded-device subject merges");
        assert_eq!(cases.len(), 1);
        assert_eq!(
            cases[0]
                .findings
                .iter()
                .map(|finding| finding.kind.as_str())
                .collect::<Vec<_>>(),
            vec!["PB-N03", "PB-R15"]
        );
    }

    fn conflict_device(id: &str, mac: &str) -> NetworkDevice {
        network_device(id, mac, "192.0.2.77")
    }

    #[test]
    fn shared_address_positive_negative_and_stale_not_when() {
        let left = conflict_device("mac:02:00:00:00:00:21", "02:00:00:00:00:21");
        let right = conflict_device("mac:02:00:00:00:00:22", "02:00:00:00:00:22");
        let evaluation = evaluate_inventory(&inventory(vec![left, right]));
        let conflict =
            finding(&evaluation, "PB-N04").expect("two recent online MACs sharing an IP fire");
        assert_eq!(fact_text(conflict, "ip"), Some("192.0.2.77".into()));

        let first = conflict_device("mac:02:00:00:00:00:23", "02:00:00:00:00:23");
        let same_mac = conflict_device("mac:02:00:00:00:00:23:clone", "02:00:00:00:00:23");
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![first, same_mac])),
                "PB-N04"
            )
            .is_none(),
            "the same hardware address is not two different hardware addresses"
        );

        let stale = conflict_device("mac:02:00:00:00:00:24", "02:00:00:00:00:24");
        let mut recent = conflict_device("mac:02:00:00:00:00:25", "02:00:00:00:00:25");
        let mut stale = stale;
        stale.last_seen = (NOW - SHARED_ADDRESS_RECENT_WINDOW_MS - 1) / 1000;
        recent.last_seen = NOW / 1000;
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![stale, recent])),
                "PB-N04"
            )
            .is_none(),
            "the stale-device not_when clause suppresses the conflict"
        );

        let offline = conflict_device("mac:02:00:00:00:00:26", "02:00:00:00:00:26");
        let mut online = conflict_device("mac:02:00:00:00:00:27", "02:00:00:00:00:27");
        let mut offline = offline;
        offline.online = false;
        online.online = true;
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![offline, online])),
                "PB-N04"
            )
            .is_none(),
            "offline inventory rows cannot prove simultaneous use"
        );
    }

    #[test]
    fn unknown_vendor_positive_negative_and_private_address_not_when() {
        let mut unknown =
            network_device("mac:02:00:00:00:00:31", "02:00:00:00:00:31", "192.0.2.31");
        unknown.vendor.clear();
        unknown.user_label.clear();
        let evaluation = evaluate_inventory(&inventory(vec![unknown]));
        let unknown_finding =
            finding(&evaluation, "PB-N05").expect("unknown non-private vendor fires");
        assert_eq!(
            fact_text(unknown_finding, "mac"),
            Some("02:00:00:00:00:31".into())
        );

        let mut private =
            network_device("mac:02:00:00:00:00:32", "02:00:00:00:00:32", "192.0.2.32");
        private.vendor = "Private address".into();
        private.user_label.clear();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![private])), "PB-N05").is_none(),
            "the explicit private/randomized-MAC label implements the not_when clause"
        );

        let mut named = network_device("mac:02:00:00:00:00:33", "02:00:00:00:00:33", "192.0.2.33");
        named.vendor.clear();
        named.user_label = "Known device".into();
        assert!(finding(&evaluate_inventory(&inventory(vec![named])), "PB-N05").is_none());

        let mut no_mac = network_device("ip:192.0.2.34", "", "192.0.2.34");
        no_mac.vendor.clear();
        no_mac.user_label.clear();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![no_mac])), "PB-N05").is_none(),
            "without a MAC the app cannot fill the card's hardware-address variable"
        );
    }

    #[test]
    fn golden_fixture_is_deterministic_across_all_supported_groups() {
        let mut new = network_device("mac:02:00:00:00:00:41", "02:00:00:00:00:41", "192.0.2.41");
        new.first_seen = (NOW - 30 * 60 * 1000) / 1000;

        let mut open = network_device("mac:02:00:00:00:00:42", "02:00:00:00:00:42", "192.0.2.42");
        open.open_ports = vec![22, 80, 443, 631, 5000, 9000];

        let conflict_left = conflict_device("mac:02:00:00:00:00:43", "02:00:00:00:00:43");
        let conflict_right = conflict_device("mac:02:00:00:00:00:44", "02:00:00:00:00:44");

        let mut unknown =
            network_device("mac:02:00:00:00:00:45", "02:00:00:00:00:45", "192.0.2.45");
        unknown.vendor.clear();
        unknown.user_label.clear();

        let inventory = inventory(vec![new, open, conflict_left, conflict_right, unknown]);
        let firewall = forwarded_status(Vec::new());
        let adblock = adblock_status(
            vec![
                adblock_list(
                    70,
                    "Ads",
                    true,
                    NOW_U64 - STALE_LIST_OLDER_THAN_MS as u64 - 1,
                    0,
                ),
                adblock_list(71, "Custom", true, NOW_U64, 6),
            ],
            "*.x.io\n",
        );
        let scorecard = [scored_item(
            ScoreBand::HighAttention,
            -1,
            vec![factor_hit("S04", 70)],
        )];
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&firewall),
                adblock_status: Some(&adblock),
                scorecard_items: Some(&scorecard),
                network_inventory: Some(&inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );

        let first = evaluate_snapshot(&snapshot);
        let second = evaluate_snapshot(&snapshot);
        assert_eq!(
            first, second,
            "the same facts must produce byte-identical findings"
        );
        assert_eq!(
            first
                .findings
                .iter()
                .map(|finding| finding.kind.as_str())
                .collect::<Vec<_>>(),
            vec![
                "PB-D06", "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-T03", "PB-D01", "PB-D07",
                "PB-N05",
            ]
        );
        assert_eq!(first.findings.len(), 9);
        assert!(
            first
                .findings
                .iter()
                .all(|finding| finding.first_seen == UnixMillis(NOW))
        );
        assert_eq!(
            fact_text(
                first
                    .findings
                    .iter()
                    .find(|finding| finding.kind.as_str() == "PB-T03")
                    .expect("golden threat finding"),
                "factor"
            ),
            Some("New destination for this application".into())
        );
        assert_eq!(
            fact_integer(
                first
                    .findings
                    .iter()
                    .find(|finding| finding.kind.as_str() == "PB-N02")
                    .expect("golden network finding"),
                "count"
            ),
            Some(6)
        );
    }

    #[test]
    fn deferred_inventory_contains_exactly_the_fact_blocked_cards() {
        let deferred = deferred_threats_dns_network_tls_cards();
        assert_eq!(
            deferred
                .iter()
                .map(|card| card.playbook_id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "PB-T01", "PB-T02", "PB-T04", "PB-T05", "PB-T06", "PB-T07", "PB-T08", "PB-T09",
                "PB-T10", "PB-T11", "PB-T12", "PB-D02", "PB-D03", "PB-D04", "PB-D05", "PB-D08",
                "PB-L01", "PB-L02", "PB-L03",
            ]
        );
        assert_eq!(deferred.len(), 19);
        assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
    }
}
