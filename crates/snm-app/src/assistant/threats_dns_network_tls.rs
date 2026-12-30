use super::dns_detectors::{
    DnsCountScope, DnsCountSubject, DnsQueryObservation, blocked_lookup_ratios_by_app,
    blocked_ratio_reaches, dns_name_is_builtin_content_network, dns_name_matches_any_suffix,
    failing_name_counts, long_name_counts_by_app, random_looking_name_counts_by_app,
    unusual_query_type_counts_by_app,
};
use super::facts::{
    FactKey, FactMap, FactSnapshot, FactSource, FactValue, UnixMillis, format_unix_ms_minutes,
};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::host_match::host_matches_exact_or_dot_boundary;
use super::network_device_detectors::{
    AppDestinationRecord, ConnectionStartTime, CountryFirstSeenRecord, DeviceLastSeenRecord,
    FirstSeenCountryAssessment, ForwardingRuleAddressReferenceKind, ForwardingRuleAddressShape,
    ForwardingRuleDirection, ForwardingRuleMatchBy, LongOpenConnectionAssessment,
    OpenConnectionEndpoint, assess_first_seen_country_observation, assess_long_open_connection,
    devices_unseen_for_at_least, forwarding_rules_referencing_old_device_address, newly_open_ports,
    no_recorded_name_counts_reaching, parallel_connection_counts_reaching,
};
use super::playbooks::playbook_reference_for_finding;
use super::review::ordered_findings;
use super::rules_policy::DeferredPolicyCard;
use super::settings::AssistantSensitivity;
use super::thresholds::{
    ALLOW_LIST_SHORT_PATTERN_MAX_CHARS, APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS,
    APP_PORT_FIRST_USE_WINDOW_MS, APP_PORT_HISTORY_MIN_AGE_MS, APP_PORT_INACTIVITY_WINDOW_MS,
    BLOCKED_QUERY_SHARE_MIN_PERCENT, BLOCKED_QUERY_SHARE_MIN_ROWS, CUSTOM_LIST_BAD_LINES_THRESHOLD,
    DAILY_COUNTER_7D_WINDOW_MS, DAILY_COUNTER_24H_WINDOW_MS, DEVICE_NOT_SEEN_THRESHOLD_MS,
    DISTINCT_BLOCKED_DOMAINS_THRESHOLD, DNS_BEHAVIOR_WINDOW_MS,
    DNS_FAILING_LOOKUP_DISTINCT_THRESHOLD, DNS_LONG_NAME_DISTINCT_THRESHOLD,
    DNS_LONG_NAME_MIN_CHARS, DNS_LOOKALIKE_MIN_LABEL_CHARS, DNS_MOSTLY_BLOCKED_MIN_LOOKUPS,
    DNS_MOSTLY_BLOCKED_MIN_PERCENT, DNS_RANDOM_MAIN_LABEL_MIN_CHARS,
    DNS_RANDOM_MIN_ENTROPY_BITS_X100, DNS_RANDOM_NAME_DISTINCT_THRESHOLD,
    DNS_UNUSUAL_QUERY_TYPE_THRESHOLD, EXACT_HEAVILY_BLOCKED_DOMAIN_THRESHOLD,
    GATEWAY_KIND_MIN_CONFIDENCE, HEAVILY_BLOCKED_DOMAIN_THRESHOLD,
    HEAVILY_BLOCKED_DOMAIN_WINDOW_MS, INBOUND_LISTED_ATTEMPTS_THRESHOLD,
    LIST_UPDATE_CONSECUTIVE_FAILURES_THRESHOLD, LISTED_DOMAIN_LOOKUP_THRESHOLD,
    LONG_OPEN_CONNECTION_THRESHOLD_MS, LOW_DEVICE_KIND_CONFIDENCE,
    MANY_DESTINATIONS_THRESHOLD_HOSTS, MANY_DESTINATIONS_WINDOW_MS, MANY_MDNS_SERVICES_THRESHOLD,
    MANY_OPEN_SERVICE_PORTS_THRESHOLD, NETWORK_HISTORY_MIN_AGE_MS, NEW_APP_FIRST_USE_WINDOW_MS,
    NEW_DEVICE_INVENTORY_WINDOW_MS, NO_RECORDED_NAME_DISTINCT_THRESHOLD,
    OUTBOUND_LISTED_CONNECTION_THRESHOLD, PARALLEL_CONNECTIONS_THRESHOLD,
    REPEATED_BLOCKS_THRESHOLD, REPEATED_BLOCKS_WINDOW_MS, SCORE_WORSE_PREVIOUS_MIN_AGE_MS,
    SHARED_ADDRESS_RECENT_WINDOW_MS, STALE_LIST_OLDER_THAN_MS, TLS_CA_RENEWAL_WARNING_DAYS,
    scale_direct, scale_inverse,
};
use snm_core::filter::{DomainPatternKind, FilterRuleAction, FilterRuleOrigin, parse_filter_list};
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
    /// Sensitivity scales the centralized detection thresholds. It changes
    /// evaluator firing only; facts, severity ordering, and card wording are
    /// unaffected.
    pub sensitivity: AssistantSensitivity,
}

pub fn deferred_threats_dns_network_tls_cards() -> Vec<DeferredPolicyCard> {
    [
        (
            "PB-T04",
            &[
                "unthrottled per-attempt blocked-event origin before daemon aggregation",
                "cross-platform process attribution for each blocked attempt",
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
            missing_facts: missing.to_vec(),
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
    evaluate_stale_lists(snapshot, context.sensitivity, &mut findings);
    evaluate_list_update_failures(snapshot, context.sensitivity, &mut findings);
    evaluate_broad_allow_entries(snapshot, &mut findings);
    evaluate_custom_list_problems(snapshot, context.sensitivity, &mut findings);
    evaluate_new_network_devices(snapshot, context.sensitivity, &mut findings);
    evaluate_many_open_services(snapshot, context.sensitivity, &mut findings);
    evaluate_unmanaged_forwarded_devices(snapshot, &mut findings);
    evaluate_shared_addresses(snapshot, context.sensitivity, &mut findings);
    evaluate_unknown_vendor_devices(snapshot, &mut findings);
    evaluate_first_network_use(snapshot, context.sensitivity, &mut findings);
    evaluate_first_use_ports(snapshot, context.sensitivity, &mut findings);
    evaluate_many_destinations_short_time(snapshot, context.sensitivity, &mut findings);
    evaluate_plaintext_connections(snapshot, &mut findings);
    evaluate_score_worse(snapshot, context.sensitivity, &mut findings);
    evaluate_daily_counter_cards(snapshot, context.sensitivity, &mut findings);
    evaluate_dns_behavior(snapshot, context.sensitivity, &mut findings);
    evaluate_network_device_batch3(snapshot, context.sensitivity, &mut findings);
    evaluate_batch2(snapshot, context.sensitivity, &mut findings);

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

fn singleton_text<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
    field: &str,
) -> Option<&'a str> {
    match singleton_value(snapshot, collection, field) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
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

fn exact_value<'a>(snapshot: &'a FactSnapshot, key: &str) -> Option<&'a FactValue> {
    let key = FactKey::new(key).ok()?;
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

fn exact_integer(snapshot: &FactSnapshot, key: &str) -> Option<i64> {
    match exact_value(snapshot, key) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

fn exact_text<'a>(snapshot: &'a FactSnapshot, key: &str) -> Option<&'a str> {
    match exact_value(snapshot, key) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn scoped_value<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
    identity: &str,
    field: &str,
) -> Option<&'a FactValue> {
    let key = super::facts::scoped_fact_key(collection, identity, field).ok()?;
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

fn scoped_integer(
    snapshot: &FactSnapshot,
    collection: &str,
    identity: &str,
    field: &str,
) -> Option<i64> {
    match scoped_value(snapshot, collection, identity, field) {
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
    app_key: String,
    host_key: String,
    app_display: String,
    destination_display: String,
    display: String,
    attention_score: i64,
    band: String,
    main_factor_id: String,
    main_reason: String,
    active_factor_count: i64,
    active_factor_ids: Vec<String>,
    inactive_factor_ids: Vec<String>,
    decision: i64,
    exe: String,
    remote_ip: String,
    proto: String,
    ports: Vec<i64>,
    active_leaves_computer: bool,
    active_outbound_initiation_observed: bool,
    is_local: bool,
    catalog_category: String,
    catalog_background_class: String,
    catalog_entry_name: String,
    catalog_expected_domain_suffixes: Vec<String>,
    catalog_protected_path: bool,
    looks_fine_effective: bool,
    looks_fine_ts_ms: Option<i64>,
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
                app_key: text_field(&fields, "app_key")
                    .unwrap_or_default()
                    .to_string(),
                host_key: text_field(&fields, "host_key")
                    .unwrap_or_default()
                    .to_string(),
                app_display: app.to_string(),
                destination_display: destination.to_string(),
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
                active_factor_ids: text_list_field(&fields, "active_factor_ids"),
                inactive_factor_ids: text_list_field(&fields, "inactive_factor_ids"),
                decision: integer_field(&fields, "decision").unwrap_or(-1),
                exe: text_field(&fields, "exe").unwrap_or_default().to_string(),
                remote_ip: text_field(&fields, "remote_ip")
                    .unwrap_or_default()
                    .to_string(),
                proto: text_field(&fields, "proto").unwrap_or_default().to_string(),
                ports: integer_list_field(&fields, "ports"),
                active_leaves_computer: bool_field(&fields, "active_leaves_computer")
                    .unwrap_or(false),
                active_outbound_initiation_observed: bool_field(
                    &fields,
                    "active_outbound_initiation_observed",
                )
                .unwrap_or(false),
                is_local: bool_field(&fields, "is_local").unwrap_or(false),
                catalog_category: text_field(&fields, "catalog_category")
                    .unwrap_or_default()
                    .to_string(),
                catalog_background_class: text_field(&fields, "catalog_background_class")
                    .unwrap_or_default()
                    .to_string(),
                catalog_entry_name: text_field(&fields, "catalog_entry_name")
                    .unwrap_or_default()
                    .to_string(),
                catalog_expected_domain_suffixes: text_list_field(
                    &fields,
                    "catalog_expected_domain_suffixes",
                ),
                catalog_protected_path: bool_field(&fields, "catalog_protected_path")
                    .unwrap_or(false),
                looks_fine_effective: bool_field(&fields, "looks_fine_effective").unwrap_or(false),
                looks_fine_ts_ms: integer_field(&fields, "looks_fine_ts"),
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
        put_fact(&mut facts, "exe", FactValue::Text(item.exe.clone()));
        put_fact(
            &mut facts,
            "catalog_category",
            FactValue::Text(item.catalog_category.clone()),
        );
        put_fact(
            &mut facts,
            "catalog_protected_path",
            FactValue::Boolean(item.catalog_protected_path),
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
    lists.sort_by_key(|list| list.list_id);
    lists
}

fn evaluate_stale_lists(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_stale_list_older_than_ms = scale_direct(STALE_LIST_OLDER_THAN_MS, sensitivity);
    for list in collected_adblock_lists(snapshot) {
        if !list.enabled {
            continue;
        }
        let age_ms = snapshot.collected_at.0.saturating_sub(list.updated_unix_ms);
        if age_ms <= scaled_stale_list_older_than_ms {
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

fn evaluate_list_update_failures(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_threshold = scale_direct(LIST_UPDATE_CONSECUTIVE_FAILURES_THRESHOLD, sensitivity);
    for list in collected_adblock_lists(snapshot) {
        if !list.enabled {
            continue;
        }
        let prefix = format!("status.list.{}", list.list_id);
        let failures = exact_integer(snapshot, &format!("{prefix}.consecutive_failures"));
        let reason = exact_text(snapshot, &format!("{prefix}.last_reason"));
        let last_failure_ms = exact_integer(snapshot, &format!("{prefix}.last_failure_ms"));
        let (Some(failures), Some(reason), Some(last_failure_ms)) =
            (failures, reason, last_failure_ms)
        else {
            continue;
        };
        if failures < scaled_threshold {
            continue;
        }
        if !matches!(reason, "http_status" | "parse" | "timeout") {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "list_name", FactValue::Text(list.name));
        put_fact(&mut facts, "list_id", FactValue::Integer(list.list_id));
        put_fact(&mut facts, "reason", FactValue::Text(reason.to_string()));
        put_fact(&mut facts, "attempts", FactValue::Integer(failures));
        put_fact(
            &mut facts,
            "last_failure_ms",
            FactValue::TimestampUnixMs(last_failure_ms),
        );
        if let Some(finding) = make_finding(
            "PB-D02",
            Severity::Medium,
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
    collected_entries(snapshot, "adblock_allow_entry")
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

fn evaluate_custom_list_problems(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_custom_list_bad_lines_threshold =
        scale_direct(CUSTOM_LIST_BAD_LINES_THRESHOLD, sensitivity);
    for list in collected_adblock_lists(snapshot) {
        let list_is_empty =
            list.domain_rules == 0 && list.network_rules == 0 && list.unsupported_lines == 0;
        if !list.category.eq_ignore_ascii_case("custom")
            || list.unsupported_lines <= scaled_custom_list_bad_lines_threshold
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
    hostname: String,
    mdns_name: String,
    mdns_services: Vec<String>,
    kind: String,
    user_kind: String,
    user_label: String,
    confidence: i64,
    gateway: bool,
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
                hostname: text_field(&fields, "hostname")
                    .unwrap_or_default()
                    .to_string(),
                mdns_name: text_field(&fields, "mdns_name")
                    .unwrap_or_default()
                    .to_string(),
                mdns_services: text_list_field(&fields, "mdns_services"),
                kind: text_field(&fields, "kind").unwrap_or_default().to_string(),
                user_kind: text_field(&fields, "user_kind")
                    .unwrap_or_default()
                    .to_string(),
                user_label: text_field(&fields, "user_label")
                    .unwrap_or_default()
                    .to_string(),
                confidence: integer_field(&fields, "confidence").unwrap_or(0),
                gateway: bool_field(&fields, "gateway").unwrap_or(false),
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

fn evaluate_new_network_devices(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_new_device_inventory_window_ms =
        scale_inverse(NEW_DEVICE_INVENTORY_WINDOW_MS, sensitivity);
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
        if age_ms > scaled_new_device_inventory_window_ms {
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
            FactValue::Integer(scaled_new_device_inventory_window_ms / (60 * 60 * 1000)),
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

fn evaluate_many_open_services(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_many_open_service_ports_threshold =
        scale_direct(MANY_OPEN_SERVICE_PORTS_THRESHOLD, sensitivity);
    for device in collected_network_devices(snapshot) {
        let user_marked_infrastructure = matches!(device.user_kind.as_str(), "router" | "nas");
        if device.id == crate::network::THIS_COMPUTER_ID
            || device.open_port_count <= scaled_many_open_service_ports_threshold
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
    id: String,
    display: String,
    enabled: bool,
    device_mac: Option<String>,
    device_ips: Vec<String>,
    match_by: String,
    direction: String,
    expiry: String,
}

fn collected_forwarded_rules(snapshot: &FactSnapshot) -> Vec<CollectedForwardedRule> {
    scoped_rows(snapshot, "forwarded_device_rule")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            Some(CollectedForwardedRule {
                display: text_field(&fields, "display")
                    .unwrap_or_default()
                    .to_string(),
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                device_mac: optional_text(text_field(&fields, "device_mac").unwrap_or_default())
                    .map(|value| crate::network::normalize_mac(&value)),
                device_ips: text_list_field(&fields, "device_ips"),
                match_by: text_field(&fields, "match_by").unwrap_or("ip").to_string(),
                direction: text_field(&fields, "direction")
                    .unwrap_or("from")
                    .to_string(),
                expiry: text_field(&fields, "expiry").unwrap_or("never").to_string(),
                id,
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

fn evaluate_shared_addresses(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_shared_address_recent_window_ms =
        scale_inverse(SHARED_ADDRESS_RECENT_WINDOW_MS, sensitivity);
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
                || left_seen_ms > scaled_shared_address_recent_window_ms
                || right_seen_ms > scaled_shared_address_recent_window_ms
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

fn singleton_text_list(snapshot: &FactSnapshot, collection: &str, field: &str) -> Vec<String> {
    match singleton_value(snapshot, collection, field) {
        Some(FactValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn expected_destination_suppression_matches(
    kind: &str,
    catalog_entry_name: &str,
    host_key: &str,
    expected_suffixes: &[String],
) -> bool {
    matches!(kind, "PB-T08" | "PB-T16" | "PB-T17" | "PB-T18")
        && !catalog_entry_name.trim().is_empty()
        && expected_suffixes
            .iter()
            .any(|suffix| host_matches_exact_or_dot_boundary(host_key, suffix))
}

fn expected_destination_suppressed_card(kind: &str, item: &CollectedScorecardItem) -> bool {
    expected_destination_suppression_matches(
        kind,
        &item.catalog_entry_name,
        &item.host_key,
        &item.catalog_expected_domain_suffixes,
    )
}

fn fact_pairs(pairs: &[(&str, FactValue)]) -> FactMap {
    let mut facts = FactMap::new();
    for (name, value) in pairs {
        put_fact(&mut facts, name, value.clone());
    }
    facts
}

fn push_batch2_finding(
    kind: &str,
    severity: Severity,
    subject_kind: SubjectKind,
    subject_id: impl Into<String>,
    facts: FactMap,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if let Some(finding) = make_finding(kind, severity, subject_kind, subject_id, facts, now) {
        findings.push(finding);
    }
}

fn scoped_row_count(snapshot: &FactSnapshot, collection: &str) -> usize {
    scoped_rows(snapshot, collection).len()
}

fn network_history_age_if_ready(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
) -> Option<i64> {
    let history_since_ms = exact_integer(snapshot, "history_since_ms")?;
    let age_ms = snapshot.collected_at.0.saturating_sub(history_since_ms);
    (age_ms >= scale_direct(NETWORK_HISTORY_MIN_AGE_MS, sensitivity)).then_some(age_ms)
}

fn network_app_first_seen(snapshot: &FactSnapshot, app_key: &str) -> Option<i64> {
    scoped_integer(snapshot, "network_app", app_key, "first_ever_seen_ms")
}

fn network_app_install_or_update(snapshot: &FactSnapshot, app_key: &str) -> Option<i64> {
    scoped_integer(snapshot, "network_app", app_key, "install_or_update_ms")
}

fn normalized_network_proto(value: &str) -> String {
    let proto = value.trim().to_ascii_lowercase();
    if proto.is_empty() {
        "unknown".to_string()
    } else {
        proto
    }
}

fn evaluate_first_network_use(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let Some(history_age_ms) = network_history_age_if_ready(snapshot, sensitivity) else {
        return;
    };
    let first_use_window_ms = scale_inverse(NEW_APP_FIRST_USE_WINDOW_MS, sensitivity);
    let install_window_ms = scale_direct(APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS, sensitivity);
    for item in collected_scorecard_items(snapshot) {
        if item.app_key.is_empty()
            || item.is_local
            || !item.active_leaves_computer
            || !item.active_outbound_initiation_observed
        {
            continue;
        }
        let Some(first_seen_ms) = network_app_first_seen(snapshot, &item.app_key) else {
            continue;
        };
        if first_seen_ms <= 0 || first_seen_ms > snapshot.collected_at.0 {
            continue;
        }
        let first_use_age_ms = snapshot.collected_at.0.saturating_sub(first_seen_ms);
        if first_use_age_ms > first_use_window_ms {
            continue;
        }
        let catalog_identified =
            !item.catalog_entry_name.is_empty() || !item.catalog_category.is_empty();
        if catalog_identified
            && let Some(install_or_update_ms) =
                network_app_install_or_update(snapshot, &item.app_key)
            && first_seen_ms.abs_diff(install_or_update_ms) <= install_window_ms.max(0) as u64
        {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "app", FactValue::Text(item.app_display.clone()));
        put_fact(
            &mut facts,
            "destination",
            FactValue::Text(item.destination_display.clone()),
        );
        put_fact(&mut facts, "app_key", FactValue::Text(item.app_key.clone()));
        put_fact(&mut facts, "exe", FactValue::Text(item.exe.clone()));
        put_fact(
            &mut facts,
            "outbound_initiation_observed",
            FactValue::Boolean(true),
        );
        put_fact(
            &mut facts,
            "first_ever_seen_ms",
            FactValue::TimestampUnixMs(first_seen_ms),
        );
        if let Some(install_or_update_ms) = network_app_install_or_update(snapshot, &item.app_key) {
            put_fact(
                &mut facts,
                "install_or_update_ms",
                FactValue::TimestampUnixMs(install_or_update_ms),
            );
        }
        put_fact(
            &mut facts,
            "history_age_ms",
            FactValue::Integer(history_age_ms),
        );
        put_fact(
            &mut facts,
            "first_use_window_ms",
            FactValue::Integer(first_use_window_ms),
        );
        put_fact(
            &mut facts,
            "catalog_identified",
            FactValue::Boolean(catalog_identified),
        );
        if let Some(finding) = make_finding(
            "PB-T05",
            Severity::Medium,
            SubjectKind::App,
            item.app_key.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedFirewallAllowRule {
    program: String,
    remote_host: String,
    remote_ports: Vec<String>,
    protocol: String,
    has_program_scope: bool,
    has_user_scope: bool,
    has_interface_scope: bool,
}

fn collected_firewall_allow_rules(snapshot: &FactSnapshot) -> Vec<CollectedFirewallAllowRule> {
    scoped_rows(snapshot, "firewall_rule")
        .into_values()
        .filter_map(|fields| {
            if !bool_field(&fields, "enabled").unwrap_or(false)
                || text_field(&fields, "action") != Some("allow")
                || !matches!(text_field(&fields, "direction"), Some("outbound" | "both"))
            {
                return None;
            }
            Some(CollectedFirewallAllowRule {
                program: text_field(&fields, "program")
                    .unwrap_or_default()
                    .to_string(),
                remote_host: text_field(&fields, "remote_host")
                    .unwrap_or_default()
                    .to_string(),
                remote_ports: text_list_field(&fields, "remote_ports"),
                protocol: text_field(&fields, "protocol")
                    .unwrap_or_default()
                    .to_string(),
                has_program_scope: bool_field(&fields, "has_program").unwrap_or(false)
                    || bool_field(&fields, "has_program_script").unwrap_or(false),
                has_user_scope: bool_field(&fields, "has_user").unwrap_or(false),
                has_interface_scope: bool_field(&fields, "has_interface").unwrap_or(false),
            })
        })
        .collect()
}

fn parse_port_range(value: &str) -> Option<(u16, u16)> {
    if let Some((start, end)) = value.split_once('-') {
        let start = start.parse::<u16>().ok()?;
        let end = end.parse::<u16>().ok()?;
        (start <= end).then_some((start, end))
    } else {
        let port = value.parse::<u16>().ok()?;
        Some((port, port))
    }
}

fn firewall_rule_covers_port(rule: &CollectedFirewallAllowRule, port: u16) -> bool {
    rule.remote_ports.is_empty()
        || rule
            .remote_ports
            .iter()
            .filter_map(|value| parse_port_range(value))
            .any(|(start, end)| start <= port && port <= end)
}

fn firewall_rule_protocol_matches(rule: &CollectedFirewallAllowRule, proto: &str) -> bool {
    let rule_proto = rule.protocol.trim();
    rule_proto.is_empty()
        || rule_proto.eq_ignore_ascii_case("any")
        || rule_proto.eq_ignore_ascii_case(proto)
        || (rule_proto.eq_ignore_ascii_case("tcp_udp") && matches!(proto, "tcp" | "udp"))
}

fn firewall_rule_program_matches(rule: &CollectedFirewallAllowRule, exe: &str) -> bool {
    let program = rule.program.trim();
    program.is_empty()
        || program == exe
        || (cfg!(windows) && !exe.is_empty() && program.eq_ignore_ascii_case(exe))
}

fn ipv4_in_cidr(ip: std::net::Ipv4Addr, base: std::net::Ipv4Addr, bits: u8) -> bool {
    if bits > 32 {
        return false;
    }
    let shift = 32_u32.saturating_sub(u32::from(bits));
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX.checked_shl(shift).unwrap_or(0)
    };
    (u32::from(ip) & mask) == (u32::from(base) & mask)
}

fn ipv6_in_cidr(ip: std::net::Ipv6Addr, base: std::net::Ipv6Addr, bits: u8) -> bool {
    if bits > 128 {
        return false;
    }
    let shift = 128_u32.saturating_sub(u32::from(bits));
    let mask = if bits == 0 {
        0
    } else {
        u128::MAX.checked_shl(shift).unwrap_or(0)
    };
    (u128::from(ip) & mask) == (u128::from(base) & mask)
}

fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((base_text, bits_text)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(base), Ok(bits)) = (
        base_text.parse::<std::net::IpAddr>(),
        bits_text.parse::<u8>(),
    ) else {
        return false;
    };
    match (ip, base) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(base)) => ipv4_in_cidr(ip, base, bits),
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(base)) => ipv6_in_cidr(ip, base, bits),
        _ => false,
    }
}

fn local_or_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
        }
        std::net::IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

fn firewall_rule_host_matches(
    rule: &CollectedFirewallAllowRule,
    item: &CollectedScorecardItem,
) -> bool {
    let host = rule.remote_host.trim().trim_end_matches('.');
    if host.is_empty() || host.eq_ignore_ascii_case("any") {
        return true;
    }
    let remote_ip = item.remote_ip.parse::<std::net::IpAddr>().ok();
    if host.eq_ignore_ascii_case("lan") {
        return remote_ip.is_some_and(local_or_private_ip);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return remote_ip.is_some_and(|ip| ip.is_loopback());
    }
    if let Ok(rule_ip) = host.parse::<std::net::IpAddr>() {
        return remote_ip.is_some_and(|ip| ip == rule_ip);
    }
    if host.contains('/')
        && let Some(ip) = remote_ip
        && ip_in_cidr(ip, host)
    {
        return true;
    }
    host_matches_exact_or_dot_boundary(&item.host_key, host)
        || host_matches_exact_or_dot_boundary(&item.destination_display, host)
}

fn user_allow_rule_covers_port(
    rules: &[CollectedFirewallAllowRule],
    item: &CollectedScorecardItem,
    proto: &str,
    port: u16,
) -> bool {
    rules.iter().any(|rule| {
        firewall_rule_program_matches(rule, &item.exe)
            && firewall_rule_protocol_matches(rule, proto)
            && firewall_rule_covers_port(rule, port)
            && firewall_rule_host_matches(rule, item)
    })
}

fn evaluate_first_use_ports(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let Some(history_age_ms) = network_history_age_if_ready(snapshot, sensitivity) else {
        return;
    };
    if snapshot
        .unavailable_sources
        .contains(&super::facts::FactSource::FirewallRules)
    {
        return;
    }
    let allow_rules = collected_firewall_allow_rules(snapshot);
    let minimum_app_history_ms = scale_direct(APP_PORT_HISTORY_MIN_AGE_MS, sensitivity);
    let inactivity_window_ms = scale_direct(APP_PORT_INACTIVITY_WINDOW_MS, sensitivity);
    let first_use_recency_window_ms = scale_inverse(APP_PORT_FIRST_USE_WINDOW_MS, sensitivity);
    for item in collected_scorecard_items(snapshot) {
        if item.app_key.is_empty()
            || item.is_local
            || !item.active_leaves_computer
            || !item.active_outbound_initiation_observed
        {
            continue;
        }
        let Some(app_first_seen_ms) = network_app_first_seen(snapshot, &item.app_key) else {
            continue;
        };
        if app_first_seen_ms <= 0 || app_first_seen_ms > snapshot.collected_at.0 {
            continue;
        }
        let app_history_ms = snapshot.collected_at.0.saturating_sub(app_first_seen_ms);
        if app_history_ms < minimum_app_history_ms {
            continue;
        }
        let proto = normalized_network_proto(&item.proto);
        let mut ports = item
            .ports
            .iter()
            .copied()
            .filter_map(|port| u16::try_from(port).ok())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        ports.sort_unstable();
        if ports.len() != 1 || proto != "tcp" {
            continue;
        }
        for port in ports {
            let identity = format!("{}\0{}\0{}", item.app_key, proto, port);
            let Some(port_first_seen_ms) =
                scoped_integer(snapshot, "network_app_port", &identity, "first_seen_ms")
            else {
                continue;
            };
            let Some(count) = scoped_integer(snapshot, "network_app_port", &identity, "count")
            else {
                continue;
            };
            if port_first_seen_ms > snapshot.collected_at.0
                || port_first_seen_ms < app_first_seen_ms
            {
                continue;
            }
            let first_use_age_ms = snapshot.collected_at.0.saturating_sub(port_first_seen_ms);
            let first_recorded_use_qualifies = first_use_age_ms <= first_use_recency_window_ms;

            let reuse_prior_last_seen_ms = scoped_integer(
                snapshot,
                "network_app_port",
                &identity,
                "reuse_prior_last_seen_ms",
            );
            let reuse_first_seen_ms = scoped_integer(
                snapshot,
                "network_app_port",
                &identity,
                "reuse_first_seen_ms",
            );
            let reuse_evidence = match (reuse_prior_last_seen_ms, reuse_first_seen_ms) {
                (Some(prior_last_seen_ms), Some(reused_first_seen_ms))
                    if prior_last_seen_ms >= port_first_seen_ms
                        && reused_first_seen_ms > prior_last_seen_ms
                        && reused_first_seen_ms <= snapshot.collected_at.0 =>
                {
                    let gap_ms = reused_first_seen_ms.saturating_sub(prior_last_seen_ms);
                    let age_ms = snapshot.collected_at.0.saturating_sub(reused_first_seen_ms);
                    Some((prior_last_seen_ms, reused_first_seen_ms, gap_ms, age_ms))
                }
                _ => None,
            };
            let reuse_qualifies = reuse_evidence.is_some_and(|(_, _, gap_ms, age_ms)| {
                gap_ms >= inactivity_window_ms && age_ms <= first_use_recency_window_ms
            });
            if !first_recorded_use_qualifies && !reuse_qualifies {
                continue;
            }
            if user_allow_rule_covers_port(&allow_rules, &item, &proto, port) {
                continue;
            }
            let mut facts = FactMap::new();
            put_fact(&mut facts, "app", FactValue::Text(item.app_display.clone()));
            put_fact(
                &mut facts,
                "destination",
                FactValue::Text(item.destination_display.clone()),
            );
            put_fact(&mut facts, "port", FactValue::Integer(i64::from(port)));
            put_fact(&mut facts, "proto", FactValue::Text(proto.clone()));
            put_fact(&mut facts, "app_key", FactValue::Text(item.app_key.clone()));
            put_fact(&mut facts, "exe", FactValue::Text(item.exe.clone()));
            put_fact(
                &mut facts,
                "outbound_initiation_observed",
                FactValue::Boolean(true),
            );
            put_fact(
                &mut facts,
                "app_first_ever_seen_ms",
                FactValue::TimestampUnixMs(app_first_seen_ms),
            );
            put_fact(
                &mut facts,
                "port_first_seen_ms",
                FactValue::TimestampUnixMs(port_first_seen_ms),
            );
            put_fact(&mut facts, "port_use_count", FactValue::Integer(count));
            put_fact(
                &mut facts,
                "port_first_use_evidence",
                FactValue::Text(
                    if reuse_qualifies {
                        "reuse_after_gap"
                    } else {
                        "first_recorded_use"
                    }
                    .to_string(),
                ),
            );
            if let Some((prior_last_seen_ms, reused_first_seen_ms, gap_ms, _)) = reuse_evidence {
                put_fact(
                    &mut facts,
                    "port_reuse_prior_last_seen_ms",
                    FactValue::TimestampUnixMs(prior_last_seen_ms),
                );
                put_fact(
                    &mut facts,
                    "port_reuse_first_seen_ms",
                    FactValue::TimestampUnixMs(reused_first_seen_ms),
                );
                put_fact(&mut facts, "port_reuse_gap_ms", FactValue::Integer(gap_ms));
            }
            put_fact(
                &mut facts,
                "history_age_ms",
                FactValue::Integer(history_age_ms),
            );
            put_fact(
                &mut facts,
                "app_history_ms",
                FactValue::Integer(app_history_ms),
            );
            put_fact(
                &mut facts,
                "catalog_expected_ports_available",
                FactValue::Boolean(false),
            );
            if let Some(finding) = make_finding(
                "PB-T06",
                Severity::Medium,
                SubjectKind::App,
                format!("{}|{}|{}", item.app_key, proto, port),
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CollectedRollingApp {
    app_key: String,
    app_display: String,
    distinct_destination_count: i64,
    ring_entry_count: i64,
    window_covered_ms: i64,
    window_length_ms: i64,
    oldest_event_ms: Option<i64>,
    newest_event_ms: Option<i64>,
}

fn collected_rolling_apps(snapshot: &FactSnapshot) -> Vec<CollectedRollingApp> {
    scoped_rows(snapshot, "rolling_app")
        .into_values()
        .filter_map(|fields| {
            let app_key = text_field(&fields, "app_key")?.to_string();
            if app_key.is_empty() {
                return None;
            }
            Some(CollectedRollingApp {
                app_key,
                app_display: text_field(&fields, "app_display")
                    .unwrap_or_default()
                    .to_string(),
                distinct_destination_count: integer_field(&fields, "distinct_destination_count")
                    .unwrap_or(0),
                ring_entry_count: integer_field(&fields, "ring_entry_count").unwrap_or(0),
                window_covered_ms: integer_field(&fields, "window_covered_ms").unwrap_or(0),
                window_length_ms: integer_field(&fields, "window_length_ms")
                    .unwrap_or(MANY_DESTINATIONS_WINDOW_MS),
                oldest_event_ms: integer_field(&fields, "oldest_event_ms"),
                newest_event_ms: integer_field(&fields, "newest_event_ms"),
            })
        })
        .collect()
}

fn rolling_catalog_exclusion_applies(items: &[CollectedScorecardItem], app_key: &str) -> bool {
    items.iter().any(|item| {
        item.app_key == app_key
            && (matches!(
                item.catalog_category.as_str(),
                "web-browser" | "email" | "cloud-sync" | "update"
            ) || item.catalog_background_class == "updater")
    })
}

fn rolling_catalog_item<'a>(
    items: &'a [CollectedScorecardItem],
    app_key: &str,
) -> Option<&'a CollectedScorecardItem> {
    items.iter().find(|item| item.app_key == app_key)
}

fn evaluate_many_destinations_short_time(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    if snapshot
        .unavailable_sources
        .contains(&super::facts::FactSource::RollingWindows)
    {
        return;
    }
    if singleton_bool(snapshot, "rolling", "active_connection_overflow_recent").unwrap_or(true) {
        return;
    }
    let coverage_ms = singleton_integer(snapshot, "rolling", "window_covered_ms").unwrap_or(0);
    if coverage_ms < MANY_DESTINATIONS_WINDOW_MS {
        return;
    }
    let scaled_threshold = scale_direct(MANY_DESTINATIONS_THRESHOLD_HOSTS, sensitivity);
    let scorecard_items = collected_scorecard_items(snapshot);
    for app in collected_rolling_apps(snapshot) {
        if app.window_covered_ms < MANY_DESTINATIONS_WINDOW_MS
            || app.window_length_ms != MANY_DESTINATIONS_WINDOW_MS
            || app.distinct_destination_count < scaled_threshold
        {
            continue;
        }
        if rolling_catalog_exclusion_applies(&scorecard_items, &app.app_key) {
            continue;
        }
        let catalog_item = rolling_catalog_item(&scorecard_items, &app.app_key);
        let display = if app.app_display.is_empty() {
            catalog_item
                .map(|item| item.app_display.clone())
                .filter(|display| !display.is_empty())
                .unwrap_or_else(|| app.app_key.clone())
        } else {
            app.app_display.clone()
        };
        let mut facts = FactMap::new();
        put_fact(&mut facts, "app", FactValue::Text(display));
        put_fact(&mut facts, "app_key", FactValue::Text(app.app_key.clone()));
        put_fact(
            &mut facts,
            "count",
            FactValue::Integer(app.distinct_destination_count),
        );
        put_fact(
            &mut facts,
            "minutes",
            FactValue::Integer(MANY_DESTINATIONS_WINDOW_MS / (60 * 1000)),
        );
        put_fact(
            &mut facts,
            "window_covered_ms",
            FactValue::Integer(app.window_covered_ms),
        );
        put_fact(
            &mut facts,
            "window_length_ms",
            FactValue::Integer(MANY_DESTINATIONS_WINDOW_MS),
        );
        put_fact(
            &mut facts,
            "ring_entry_count",
            FactValue::Integer(app.ring_entry_count),
        );
        put_fact(
            &mut facts,
            "active_connection_overflow_recent",
            FactValue::Boolean(false),
        );
        put_fact(
            &mut facts,
            "evicted_app_count",
            singleton_value(snapshot, "rolling", "evicted_app_count")
                .cloned()
                .unwrap_or(FactValue::Integer(0)),
        );
        if let Some(oldest_event_ms) = app.oldest_event_ms {
            put_fact(
                &mut facts,
                "oldest_event_ms",
                FactValue::TimestampUnixMs(oldest_event_ms),
            );
        }
        if let Some(newest_event_ms) = app.newest_event_ms {
            put_fact(
                &mut facts,
                "newest_event_ms",
                FactValue::TimestampUnixMs(newest_event_ms),
            );
        }
        if let Some(item) = catalog_item {
            put_fact(
                &mut facts,
                "catalog_category",
                FactValue::Text(item.catalog_category.clone()),
            );
            put_fact(
                &mut facts,
                "catalog_background_class",
                FactValue::Text(item.catalog_background_class.clone()),
            );
            put_fact(
                &mut facts,
                "catalog_entry_name",
                FactValue::Text(item.catalog_entry_name.clone()),
            );
        }
        if let Some(finding) = make_finding(
            "PB-T07",
            Severity::Medium,
            SubjectKind::App,
            app.app_key.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    evaluate_scorecard_factor_findings_batch2(snapshot, findings);
    evaluate_threat_visibility_findings_batch2(snapshot, findings);
    evaluate_dns_state_findings_batch2(snapshot, findings);
    evaluate_dns_list_findings_batch2(snapshot, findings);
    evaluate_dns_query_findings_batch2(snapshot, sensitivity, findings);
    evaluate_network_inventory_findings_batch2(snapshot, sensitivity, findings);
    evaluate_tls_findings_batch2(snapshot, sensitivity, findings);
}

const SCORECARD_FACTOR_CARDS: [(&str, &str, Severity); 14] = [
    ("S01", "PB-T13", Severity::High),
    ("S02", "PB-T14", Severity::High),
    ("S03", "PB-T15", Severity::Medium),
    ("S04", "PB-T16", Severity::Medium),
    ("S05", "PB-T17", Severity::Medium),
    ("S06", "PB-T18", Severity::Low),
    ("S07", "PB-T19", Severity::Medium),
    ("S08", "PB-T20", Severity::High),
    ("S09", "PB-T21", Severity::Medium),
    ("S10", "PB-T22", Severity::High),
    ("S11", "PB-T23", Severity::Medium),
    ("S12", "PB-T24", Severity::High),
    ("R03", "PB-T25", Severity::Medium),
    ("U01", "PB-T26", Severity::Medium),
];

fn scorecard_item_fact_map(item: &CollectedScorecardItem) -> FactMap {
    fact_pairs(&[
        ("item", FactValue::Text(item.display.clone())),
        ("item_key", FactValue::Text(item.item_key.clone())),
        ("score", FactValue::Integer(item.attention_score)),
        ("decision", FactValue::Integer(item.decision)),
        ("exe", FactValue::Text(item.exe.clone())),
        (
            "catalog_category",
            FactValue::Text(item.catalog_category.clone()),
        ),
        (
            "catalog_protected_path",
            FactValue::Boolean(item.catalog_protected_path),
        ),
    ])
}

fn evaluate_scorecard_factor_findings_batch2(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let factor_titles = scorecard_factor_titles(snapshot);
    let items = collected_scorecard_items(snapshot);
    for item in &items {
        if item.decision != 0 {
            for (factor_id, kind, severity) in SCORECARD_FACTOR_CARDS {
                if !item.active_factor_ids.iter().any(|id| id == factor_id) {
                    continue;
                }
                if expected_destination_suppressed_card(kind, item) {
                    continue;
                }
                let mut facts = scorecard_item_fact_map(item);
                put_fact(
                    &mut facts,
                    "factor",
                    FactValue::Text(
                        factor_titles
                            .get(factor_id)
                            .cloned()
                            .unwrap_or_else(|| factor_id.to_string()),
                    ),
                );
                put_fact(
                    &mut facts,
                    "factor_id",
                    FactValue::Text(factor_id.to_string()),
                );
                push_batch2_finding(
                    kind,
                    severity,
                    SubjectKind::App,
                    item.item_key.clone(),
                    facts,
                    snapshot.collected_at,
                    findings,
                );
            }
        }
        if !item.inactive_factor_ids.is_empty() {
            let mut facts = scorecard_item_fact_map(item);
            put_fact(
                &mut facts,
                "unavailable_check_count",
                FactValue::Integer(item.inactive_factor_ids.len().min(i64::MAX as usize) as i64),
            );
            push_batch2_finding(
                "PB-T27",
                Severity::Low,
                SubjectKind::App,
                item.item_key.clone(),
                facts,
                snapshot.collected_at,
                findings,
            );
        }
    }

    if let Some(omitted) = singleton_integer(snapshot, "scorecard", "item_rows_truncated")
        .filter(|omitted| *omitted > 0)
    {
        let mut facts = fact_pairs(&[("omitted_scorecard_row_count", FactValue::Integer(omitted))]);
        if let Some(item) = items.first() {
            put_fact(
                &mut facts,
                "item_key",
                FactValue::Text(item.item_key.clone()),
            );
        }
        push_batch2_finding(
            "PB-T28",
            Severity::Low,
            SubjectKind::System,
            "scorecard.inventory-truncated",
            facts,
            snapshot.collected_at,
            findings,
        );
    }
}

fn evaluate_threat_visibility_findings_batch2(
    snapshot: &FactSnapshot,
    findings: &mut Vec<Finding>,
) {
    let blocked_count = scoped_row_count(snapshot, "blocked_connection");
    if blocked_count == snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES {
        push_batch2_finding(
            "PB-T29",
            Severity::Low,
            SubjectKind::System,
            "firewall.blocked-history-capacity",
            fact_pairs(&[(
                "retained_blocked_row_count",
                FactValue::Integer(blocked_count.min(i64::MAX as usize) as i64),
            )]),
            snapshot.collected_at,
            findings,
        );
    }

    let backend = singleton_text(snapshot, "firewall", "backend").unwrap_or_default();
    if backend == "linux-nftables" {
        for fields in scoped_rows(snapshot, "blocked_connection").into_values() {
            let direction = text_field(&fields, "direction").unwrap_or_default();
            if direction != "outbound" {
                continue;
            }
            let has_pid = bool_field(&fields, "has_pid").unwrap_or(false);
            let process_display = text_field(&fields, "process_display").unwrap_or_default();
            if has_pid && !process_display.trim().is_empty() {
                continue;
            }
            let destination = text_field(&fields, "destination").unwrap_or_default();
            let id = text_field(&fields, "id").unwrap_or("blocked-connection");
            push_batch2_finding(
                "PB-T30",
                Severity::Low,
                SubjectKind::System,
                format!("blocked-connection-no-process:{id}"),
                fact_pairs(&[
                    ("direction", FactValue::Text(direction.to_string())),
                    ("destination", FactValue::Text(destination.to_string())),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }

    if let Some(omitted) =
        singleton_integer(snapshot, "firewall", "threat_indicator_hit_rows_truncated")
            .filter(|omitted| *omitted > 0)
    {
        push_batch2_finding(
            "PB-T31",
            Severity::Low,
            SubjectKind::System,
            "firewall.threat-hit-evidence-truncated",
            fact_pairs(&[("omitted_threat_hit_row_count", FactValue::Integer(omitted))]),
            snapshot.collected_at,
            findings,
        );
    }

    for fields in scoped_rows(snapshot, "threat_indicator_hit").into_values() {
        let count = integer_field(&fields, "count_since_previous_status").unwrap_or(0);
        if count <= 0 {
            continue;
        }
        let kind = text_field(&fields, "kind").unwrap_or_default();
        let value = text_field(&fields, "value").unwrap_or_default();
        if kind.is_empty() || value.is_empty() {
            continue;
        }
        let mut facts = fact_pairs(&[
            ("threat_kind", FactValue::Text(kind.to_string())),
            ("value", FactValue::Text(value.to_string())),
            ("hit_count", FactValue::Integer(count)),
        ]);
        if let Some(last) = integer_field(&fields, "last") {
            put_fact(&mut facts, "last", FactValue::TimestampUnixMs(last));
        }
        push_batch2_finding(
            "PB-T32",
            Severity::High,
            SubjectKind::System,
            format!("threat-hit:{kind}:{value}"),
            facts,
            snapshot.collected_at,
            findings,
        );
    }
}

fn evaluate_dns_state_findings_batch2(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let now = snapshot.collected_at;
    let system_subject = "dns-filtering-resolver";
    let system = |kind: &str,
                  severity: Severity,
                  subject: &str,
                  facts: FactMap,
                  findings: &mut Vec<Finding>| {
        push_batch2_finding(
            kind,
            severity,
            SubjectKind::Service,
            subject,
            facts,
            now,
            findings,
        );
    };

    if singleton_bool(snapshot, "adblock", "enabled") == Some(true)
        && singleton_bool(snapshot, "adblock", "resolver_running") == Some(false)
    {
        system(
            "PB-D09",
            Severity::High,
            system_subject,
            FactMap::new(),
            findings,
        );
    }
    if let Some(error) =
        singleton_text(snapshot, "adblock", "last_error").filter(|error| !error.trim().is_empty())
    {
        system(
            "PB-D10",
            Severity::Medium,
            system_subject,
            fact_pairs(&[("error", FactValue::Text(error.to_string()))]),
            findings,
        );
    }
    if singleton_bool(snapshot, "adblock", "encrypted_dns_enabled") == Some(true)
        && singleton_bool(snapshot, "adblock", "encrypted_dns_active") == Some(false)
    {
        system(
            "PB-D11",
            Severity::Medium,
            "encrypted-dns",
            FactMap::new(),
            findings,
        );
    }
    if let Some(error) = singleton_text(snapshot, "adblock", "encrypted_dns_last_error")
        .filter(|error| !error.trim().is_empty())
    {
        system(
            "PB-D12",
            Severity::Medium,
            "encrypted-dns",
            fact_pairs(&[("error", FactValue::Text(error.to_string()))]),
            findings,
        );
    }
    if let Some(count) = singleton_integer(snapshot, "adblock", "encrypted_dns_failures_total")
        .filter(|count| *count > 0)
    {
        system(
            "PB-D13",
            Severity::Low,
            "encrypted-dns",
            fact_pairs(&[("encrypted_dns_failure_count", FactValue::Integer(count))]),
            findings,
        );
    }
    if let Some(count) =
        singleton_integer(snapshot, "adblock", "upstream_errors_total").filter(|count| *count > 0)
    {
        system(
            "PB-D14",
            Severity::Low,
            system_subject,
            fact_pairs(&[("upstream_error_count", FactValue::Integer(count))]),
            findings,
        );
    }
    if singleton_text_list(snapshot, "adblock", "upstreams").is_empty()
        && singleton_bool(snapshot, "adblock", "encrypted_dns_active") == Some(false)
    {
        system(
            "PB-D15",
            Severity::High,
            system_subject,
            FactMap::new(),
            findings,
        );
    }
    if let Some(mode) =
        singleton_text(snapshot, "adblock", "query_log_mode").filter(|mode| *mode != "Full")
    {
        system(
            "PB-D16",
            Severity::Low,
            system_subject,
            fact_pairs(&[("mode", FactValue::Text(mode.to_string()))]),
            findings,
        );
    }

    if let Some(query_rows) = singleton_integer(snapshot, "adblock", "recent_query_row_count")
        .filter(|count| *count == snm_core::MAX_DNS_QUERY_LOG_ENTRIES as i64)
    {
        system(
            "PB-D17",
            Severity::Low,
            system_subject,
            fact_pairs(&[("retained_query_row_count", FactValue::Integer(query_rows))]),
            findings,
        );
    }
    if let Some(paused_until) = singleton_integer(snapshot, "adblock", "paused_until")
        .filter(|paused_until| *paused_until > now.0)
    {
        system(
            "PB-D18",
            Severity::Medium,
            system_subject,
            fact_pairs(&[(
                "until",
                FactValue::Text(format_unix_ms_minutes(paused_until)),
            )]),
            findings,
        );
    }
}

fn evaluate_dns_list_findings_batch2(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    let lists = collected_adblock_lists(snapshot);
    if singleton_bool(snapshot, "adblock", "enabled") == Some(true)
        && singleton_integer(snapshot, "adblock", "list_rows_truncated") == Some(0)
        && !lists.iter().any(|list| list.enabled)
    {
        push_batch2_finding(
            "PB-D19",
            Severity::Medium,
            SubjectKind::Service,
            "dns-filtering-lists",
            FactMap::new(),
            snapshot.collected_at,
            findings,
        );
    }

    for list in &lists {
        if list.enabled && list.domain_rules == 0 && list.network_rules == 0 {
            push_batch2_finding(
                "PB-D20",
                Severity::Medium,
                SubjectKind::List,
                format!("adblock-list:{}", list.list_id),
                fact_pairs(&[
                    ("list_name", FactValue::Text(list.name.clone())),
                    ("list_id", FactValue::Integer(list.list_id)),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }

    if let Some(omitted) =
        singleton_integer(snapshot, "adblock", "list_rows_truncated").filter(|omitted| *omitted > 0)
    {
        push_batch2_finding(
            "PB-D21",
            Severity::Low,
            SubjectKind::System,
            "dns-list-evidence-truncated",
            fact_pairs(&[("omitted_list_row_count", FactValue::Integer(omitted))]),
            snapshot.collected_at,
            findings,
        );
    }

    for (field, list_name, subject) in [
        (
            "allow_entry_rows_truncated",
            "allow list",
            "personal-dns-allow-list",
        ),
        (
            "block_entry_rows_truncated",
            "block list",
            "personal-dns-block-list",
        ),
    ] {
        if let Some(omitted) =
            singleton_integer(snapshot, "adblock", field).filter(|omitted| *omitted > 0)
        {
            push_batch2_finding(
                "PB-D22",
                Severity::Low,
                SubjectKind::List,
                subject,
                fact_pairs(&[
                    ("list_name", FactValue::Text(list_name.to_string())),
                    ("omitted_personal_entry_count", FactValue::Integer(omitted)),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }

    for entry in collected_entries(snapshot, "adblock_block_entry") {
        if !broad_block_entry(&entry.normalized) {
            continue;
        }
        push_batch2_finding(
            "PB-D30",
            Severity::Medium,
            SubjectKind::Domain,
            format!("block-pattern:{}", entry.normalized),
            fact_pairs(&[
                ("pattern", FactValue::Text(entry.raw.clone())),
                ("domain", FactValue::Text(entry.raw.clone())),
            ]),
            snapshot.collected_at,
            findings,
        );
    }
}

fn collected_entries(snapshot: &FactSnapshot, collection: &str) -> Vec<CollectedAllowEntry> {
    let mut entries = scoped_rows(snapshot, collection)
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

fn broad_block_entry(normalized: &str) -> bool {
    let value = normalized.trim().trim_end_matches('.').to_ascii_lowercase();
    if value == "*" {
        return true;
    }
    let value = value.strip_prefix("@@").unwrap_or(value.as_str());
    let (suffix, explicit_suffix) = if let Some(suffix) = value.strip_prefix("*.") {
        (suffix, true)
    } else if let Some(rest) = value.strip_prefix("||") {
        let Some(end) = rest.find('^') else {
            return false;
        };
        let after = &rest[end + 1..];
        if !(after.is_empty() || after.starts_with('$')) {
            return false;
        }
        (&rest[..end], true)
    } else {
        (value, false)
    };
    let suffix = suffix.trim().trim_end_matches('.');
    if suffix.is_empty()
        || suffix.contains(char::is_whitespace)
        || suffix.contains('*')
        || suffix.contains('/')
    {
        return false;
    }
    let mut label_count = 0_usize;
    for label in suffix.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return false;
        }
        label_count += 1;
    }
    label_count == 1
        || (explicit_suffix && suffix.chars().count() <= ALLOW_LIST_SHORT_PATTERN_MAX_CHARS)
}

#[derive(Clone, Debug)]
struct CollectedAdblockQuery {
    domain: String,
    result: String,
    count: i64,
    count_last_hour: i64,
    count_last_24h: i64,
    list_id: i64,
    has_list_id: bool,
    last_seen_unix_ms: i64,
    client_process_names: Vec<String>,
}

fn collected_adblock_queries(snapshot: &FactSnapshot) -> Vec<CollectedAdblockQuery> {
    scoped_rows(snapshot, "adblock_query")
        .into_values()
        .filter_map(|fields| {
            let domain = text_field(&fields, "domain")?.to_string();
            (!domain.is_empty()).then_some(CollectedAdblockQuery {
                result: text_field(&fields, "result")
                    .unwrap_or_default()
                    .to_string(),
                count: integer_field(&fields, "count").unwrap_or(0),
                count_last_hour: integer_field(&fields, "count_last_hour").unwrap_or(0),
                count_last_24h: integer_field(&fields, "count_last_24h").unwrap_or(0),
                list_id: integer_field(&fields, "list_id").unwrap_or(0),
                has_list_id: bool_field(&fields, "has_list_id").unwrap_or(false),
                last_seen_unix_ms: integer_field(&fields, "last_seen").unwrap_or(0),
                client_process_names: text_list_field(&fields, "client_process_names"),
                domain,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedDailyDomainCounter {
    domain: String,
    blocked_24h: i64,
    listed_7d: i64,
}

fn collected_daily_domain_counters(snapshot: &FactSnapshot) -> Vec<CollectedDailyDomainCounter> {
    scoped_rows(snapshot, "daily_dns_domain")
        .into_values()
        .filter_map(|fields| {
            let domain = text_field(&fields, "domain")?.to_string();
            (!domain.is_empty()).then_some(CollectedDailyDomainCounter {
                blocked_24h: integer_field(&fields, "blocked_24h").unwrap_or(0),
                listed_7d: integer_field(&fields, "listed_7d").unwrap_or(0),
                domain,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedDailyThreatCounter {
    direction: String,
    kind: String,
    list_name: String,
    subject: String,
    target: String,
    count_24h: i64,
}

fn collected_daily_threat_counters(snapshot: &FactSnapshot) -> Vec<CollectedDailyThreatCounter> {
    scoped_rows(snapshot, "daily_threat")
        .into_values()
        .filter_map(|fields| {
            let direction = text_field(&fields, "direction")?.to_string();
            let target = text_field(&fields, "target")?.to_string();
            let list_name = text_field(&fields, "list_name")?.to_string();
            (!direction.is_empty() && !target.is_empty() && !list_name.is_empty()).then_some(
                CollectedDailyThreatCounter {
                    kind: text_field(&fields, "kind").unwrap_or_default().to_string(),
                    subject: text_field(&fields, "subject")
                        .unwrap_or_default()
                        .to_string(),
                    count_24h: integer_field(&fields, "count_24h").unwrap_or(0),
                    direction,
                    list_name,
                    target,
                },
            )
        })
        .collect()
}

fn daily_counter_history_ready(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    required_window_ms: i64,
) -> bool {
    let Some(history_since_ms) = exact_integer(snapshot, "daily_counter_history_since_ms") else {
        return false;
    };
    snapshot.collected_at.0.saturating_sub(history_since_ms)
        >= scale_direct(required_window_ms, sensitivity)
}

fn domain_user_allowlisted(snapshot: &FactSnapshot, domain: &str) -> bool {
    let normalized_domain =
        super::host_match::normalize_host_for_exact_or_dot_boundary_match(domain);
    collected_allow_entries(snapshot).iter().any(|entry| {
        parse_filter_list(&entry.raw, 0, FilterRuleOrigin::Personal)
            .domain_rules
            .iter()
            .any(|rule| {
                if rule.action != FilterRuleAction::Allow {
                    return false;
                }
                let suffix =
                    super::host_match::normalize_host_for_exact_or_dot_boundary_match(&rule.name);
                match rule.kind {
                    DomainPatternKind::ExactHost => normalized_domain == suffix,
                    DomainPatternKind::DomainSuffix => {
                        host_matches_exact_or_dot_boundary(&normalized_domain, &suffix)
                    }
                }
            })
    })
}

fn latest_enabled_list_name_for_domain(snapshot: &FactSnapshot, domain: &str) -> Option<String> {
    let query = collected_adblock_queries(snapshot)
        .into_iter()
        .filter(|query| query.domain == domain && query.has_list_id && query.result == "blocked")
        .max_by(|left, right| {
            left.last_seen_unix_ms
                .cmp(&right.last_seen_unix_ms)
                .then_with(|| left.list_id.cmp(&right.list_id))
        })?;
    collected_adblock_lists(snapshot)
        .into_iter()
        .find(|list| list.enabled && list.list_id == query.list_id)
        .map(|list| list.name)
}

fn firewall_host_pattern_covers_ip(pattern: &str, target: std::net::IpAddr) -> bool {
    let host = pattern.trim().trim_end_matches('.');
    if host.is_empty() || host.eq_ignore_ascii_case("any") {
        return true;
    }
    if host.eq_ignore_ascii_case("lan") {
        return local_or_private_ip(target);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return target.is_loopback();
    }
    if let Ok(rule_ip) = host.parse::<std::net::IpAddr>() {
        return rule_ip == target;
    }
    host.contains('/') && ip_in_cidr(target, host)
}

fn unscoped_firewall_allow_covers_ip(rules: &[CollectedFirewallAllowRule], target: &str) -> bool {
    let Ok(target) = target.parse::<std::net::IpAddr>() else {
        return false;
    };
    rules.iter().any(|rule| {
        rule.program.trim().is_empty()
            && !rule.has_program_scope
            && !rule.has_user_scope
            && !rule.has_interface_scope
            && rule.remote_ports.is_empty()
            && (rule.protocol.trim().is_empty() || rule.protocol.eq_ignore_ascii_case("any"))
            && firewall_host_pattern_covers_ip(&rule.remote_host, target)
    })
}

fn evaluate_plaintext_connections(snapshot: &FactSnapshot, findings: &mut Vec<Finding>) {
    if snapshot
        .unavailable_sources
        .contains(&FactSource::CatalogPortMetadata)
    {
        return;
    }
    for fields in scoped_rows(snapshot, "scorecard_item_port").into_values() {
        if bool_field(&fields, "catalog_row_present") != Some(true)
            || bool_field(&fields, "catalog_protocol_matches") != Some(true)
            || bool_field(&fields, "catalog_cleartext") != Some(true)
            || bool_field(&fields, "happened_in_review_window") != Some(true)
            || bool_field(&fields, "is_local") != Some(false)
            || bool_field(&fields, "catalog_updater_class") == Some(true)
        {
            continue;
        }
        let remote_ip = text_field(&fields, "remote_ip").unwrap_or_default();
        if remote_ip
            .parse::<std::net::IpAddr>()
            .ok()
            .is_some_and(crate::collector::is_private_or_local)
        {
            continue;
        }
        let item_key = text_field(&fields, "item_key").unwrap_or_default();
        let app = text_field(&fields, "app_display").unwrap_or_default();
        let destination = text_field(&fields, "destination_display").unwrap_or_default();
        let protocol = text_field(&fields, "protocol").unwrap_or_default();
        let Some(port) = integer_field(&fields, "port") else {
            continue;
        };
        if item_key.is_empty()
            || app.is_empty()
            || destination.is_empty()
            || !matches!(protocol, "tcp" | "udp")
            || port <= 0
        {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "app", FactValue::Text(app.to_string()));
        put_fact(
            &mut facts,
            "destination",
            FactValue::Text(destination.to_string()),
        );
        put_fact(&mut facts, "port", FactValue::Integer(port));
        put_fact(
            &mut facts,
            "item_key",
            FactValue::Text(item_key.to_string()),
        );
        put_fact(
            &mut facts,
            "app_key",
            FactValue::Text(
                text_field(&fields, "app_key")
                    .unwrap_or_default()
                    .to_string(),
            ),
        );
        put_fact(
            &mut facts,
            "exe",
            FactValue::Text(text_field(&fields, "exe").unwrap_or_default().to_string()),
        );
        put_fact(
            &mut facts,
            "protocol",
            FactValue::Text(protocol.to_string()),
        );
        put_fact(
            &mut facts,
            "catalog_service_name",
            FactValue::Text(
                text_field(&fields, "catalog_service_name")
                    .unwrap_or_default()
                    .to_string(),
            ),
        );
        put_fact(&mut facts, "catalog_cleartext", FactValue::Boolean(true));
        put_fact(
            &mut facts,
            "review_window_membership",
            FactValue::Boolean(true),
        );
        let subject = format!("{}|{}|{}", item_key, protocol, port);
        if let Some(finding) = make_finding(
            "PB-T09",
            Severity::Medium,
            SubjectKind::App,
            subject,
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn band_rank(band: &str) -> Option<i64> {
    match band {
        "low" => Some(0),
        "review" => Some(1),
        "high_attention" => Some(2),
        _ => None,
    }
}

fn evaluate_score_worse(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    if snapshot
        .unavailable_sources
        .contains(&FactSource::ScorecardFeedback)
    {
        return;
    }
    #[derive(Clone, Debug)]
    struct HistoryRow {
        day: i64,
        score: i64,
        band: String,
        day_start_ms: i64,
        day_end_ms: i64,
    }

    let mut histories: BTreeMap<String, Vec<HistoryRow>> = BTreeMap::new();
    for fields in scoped_rows(snapshot, "scorecard_score_history").into_values() {
        if text_field(&fields, "timestamp_precision") != Some("utc_day") {
            continue;
        }
        let Some(item_key) = text_field(&fields, "item_key") else {
            continue;
        };
        let (Some(day), Some(score), Some(band), Some(day_start_ms), Some(day_end_ms)) = (
            integer_field(&fields, "day"),
            integer_field(&fields, "score"),
            text_field(&fields, "band"),
            integer_field(&fields, "day_start"),
            integer_field(&fields, "day_end"),
        ) else {
            continue;
        };
        histories
            .entry(item_key.to_string())
            .or_default()
            .push(HistoryRow {
                day,
                score,
                band: band.to_string(),
                day_start_ms,
                day_end_ms,
            });
    }

    let minimum_age_ms = scale_direct(SCORE_WORSE_PREVIOUS_MIN_AGE_MS, sensitivity);
    for item in collected_scorecard_items(snapshot) {
        let Some(rows) = histories.get(&item.item_key) else {
            continue;
        };
        let Some(previous) = rows
            .iter()
            .filter(|row| row.day_end_ms <= snapshot.collected_at.0.saturating_sub(minimum_age_ms))
            .max_by_key(|row| (row.day_end_ms, row.day))
        else {
            continue;
        };
        let (Some(current_rank), Some(previous_rank)) =
            (band_rank(&item.band), band_rank(&previous.band))
        else {
            continue;
        };
        if current_rank <= previous_rank {
            continue;
        }
        if item.decision == 0 {
            if !item.looks_fine_effective {
                continue;
            }
            let Some(looks_fine_ts_ms) = item.looks_fine_ts_ms else {
                continue;
            };
            // History rows have UTC-day precision only. A looks-fine decision
            // on or after the row's UTC day is treated as potentially later
            // rather than inventing an exact intra-day ordering the SX02 store
            // does not persist.
            if looks_fine_ts_ms >= previous.day_start_ms {
                continue;
            }
        }

        let mut facts = FactMap::new();
        put_fact(&mut facts, "item", FactValue::Text(item.display.clone()));
        put_fact(
            &mut facts,
            "item_key",
            FactValue::Text(item.item_key.clone()),
        );
        put_fact(&mut facts, "app_key", FactValue::Text(item.app_key.clone()));
        put_fact(&mut facts, "exe", FactValue::Text(item.exe.clone()));
        put_fact(&mut facts, "old_score", FactValue::Integer(previous.score));
        put_fact(
            &mut facts,
            "new_score",
            FactValue::Integer(item.attention_score),
        );
        put_fact(
            &mut facts,
            "previous_band",
            FactValue::Text(previous.band.clone()),
        );
        put_fact(&mut facts, "new_band", FactValue::Text(item.band.clone()));
        put_fact(
            &mut facts,
            "previous_ts_ms",
            FactValue::TimestampUnixMs(previous.day_start_ms),
        );
        put_fact(
            &mut facts,
            "previous_day_end_ms",
            FactValue::TimestampUnixMs(previous.day_end_ms),
        );
        put_fact(
            &mut facts,
            "score_history_precision",
            FactValue::Text("utc_day".into()),
        );
        if let Some(finding) = make_finding(
            "PB-T12",
            Severity::Low,
            SubjectKind::App,
            item.item_key.clone(),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_daily_counter_cards(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    if daily_counter_history_ready(snapshot, sensitivity, DAILY_COUNTER_24H_WINDOW_MS) {
        let blocked_threshold = scale_direct(EXACT_HEAVILY_BLOCKED_DOMAIN_THRESHOLD, sensitivity);
        let outbound_threshold = scale_direct(OUTBOUND_LISTED_CONNECTION_THRESHOLD, sensitivity);
        let inbound_threshold = scale_direct(INBOUND_LISTED_ATTEMPTS_THRESHOLD, sensitivity);
        let firewall_allow_rules = collected_firewall_allow_rules(snapshot);
        for row in collected_daily_domain_counters(snapshot) {
            if row.blocked_24h >= blocked_threshold
                && !domain_user_allowlisted(snapshot, &row.domain)
            {
                push_batch2_finding(
                    "PB-D03",
                    Severity::Low,
                    SubjectKind::Domain,
                    row.domain.clone(),
                    fact_pairs(&[
                        ("domain", FactValue::Text(row.domain.clone())),
                        ("count", FactValue::Integer(row.blocked_24h)),
                        ("hours", FactValue::Integer(24)),
                    ]),
                    snapshot.collected_at,
                    findings,
                );
            }
        }
        for row in collected_daily_threat_counters(snapshot) {
            if row.direction == "out"
                && row.kind == "ip"
                && row.target.parse::<std::net::IpAddr>().is_ok()
                && row.count_24h >= outbound_threshold
                && !unscoped_firewall_allow_covers_ip(&firewall_allow_rules, &row.target)
            {
                push_batch2_finding(
                    "PB-T01",
                    Severity::High,
                    SubjectKind::App,
                    format!("{}|{}", row.subject, row.target),
                    fact_pairs(&[
                        ("app", FactValue::Text(row.subject.clone())),
                        ("ip", FactValue::Text(row.target.clone())),
                        ("list_name", FactValue::Text(row.list_name.clone())),
                        ("count", FactValue::Integer(row.count_24h)),
                        ("hours", FactValue::Integer(24)),
                    ]),
                    snapshot.collected_at,
                    findings,
                );
            } else if row.direction == "in"
                && row.kind == "ip"
                && row.target.parse::<std::net::IpAddr>().is_ok()
                && row.count_24h >= inbound_threshold
            {
                push_batch2_finding(
                    "PB-T10",
                    Severity::Medium,
                    SubjectKind::System,
                    format!("inbound|{}", row.target),
                    fact_pairs(&[
                        ("ip", FactValue::Text(row.target.clone())),
                        ("list_name", FactValue::Text(row.list_name.clone())),
                        ("count", FactValue::Integer(row.count_24h)),
                        ("hours", FactValue::Integer(24)),
                    ]),
                    snapshot.collected_at,
                    findings,
                );
            }
        }
    }

    if daily_counter_history_ready(snapshot, sensitivity, DAILY_COUNTER_7D_WINDOW_MS) {
        let listed_threshold = scale_direct(LISTED_DOMAIN_LOOKUP_THRESHOLD, sensitivity);
        for row in collected_daily_domain_counters(snapshot) {
            if row.listed_7d < listed_threshold || domain_user_allowlisted(snapshot, &row.domain) {
                continue;
            }
            let Some(list_name) = latest_enabled_list_name_for_domain(snapshot, &row.domain) else {
                continue;
            };
            push_batch2_finding(
                "PB-T02",
                Severity::High,
                SubjectKind::Domain,
                row.domain.clone(),
                fact_pairs(&[
                    ("domain", FactValue::Text(row.domain.clone())),
                    ("list_name", FactValue::Text(list_name)),
                    ("count", FactValue::Integer(row.listed_7d)),
                    ("days", FactValue::Integer(7)),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }
}

fn evaluate_dns_query_findings_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_heavily_blocked_domain_threshold =
        scale_direct(HEAVILY_BLOCKED_DOMAIN_THRESHOLD, sensitivity);
    let scaled_repeated_blocks_threshold = scale_direct(REPEATED_BLOCKS_THRESHOLD, sensitivity);
    let scaled_distinct_blocked_domains_threshold =
        scale_direct(DISTINCT_BLOCKED_DOMAINS_THRESHOLD, sensitivity);
    let scaled_blocked_query_share_min_percent =
        scale_direct(BLOCKED_QUERY_SHARE_MIN_PERCENT, sensitivity);
    let queries = collected_adblock_queries(snapshot);
    let mut by_domain: BTreeMap<String, Vec<&CollectedAdblockQuery>> = BTreeMap::new();
    for query in &queries {
        by_domain
            .entry(query.domain.clone())
            .or_default()
            .push(query);
    }

    for (domain, rows) in &by_domain {
        let blocked_rows = rows
            .iter()
            .filter(|row| row.result == "blocked")
            .copied()
            .collect::<Vec<_>>();
        let blocked_24h: i64 = blocked_rows.iter().map(|row| row.count_last_24h).sum();
        if blocked_24h >= scaled_heavily_blocked_domain_threshold {
            push_batch2_finding(
                "PB-D23",
                Severity::Medium,
                SubjectKind::Domain,
                domain.clone(),
                fact_pairs(&[
                    ("blocked_count_24h", FactValue::Integer(blocked_24h)),
                    ("domain", FactValue::Text(domain.clone())),
                    (
                        "hours",
                        FactValue::Integer(HEAVILY_BLOCKED_DOMAIN_WINDOW_MS / (60 * 60 * 1000)),
                    ),
                ]),
                snapshot.collected_at,
                findings,
            );
        }

        let has_blocked = !blocked_rows.is_empty();
        let has_non_blocked = rows.iter().any(|row| row.result != "blocked");
        if has_blocked && has_non_blocked {
            push_batch2_finding(
                "PB-D24",
                Severity::Medium,
                SubjectKind::Domain,
                domain.clone(),
                fact_pairs(&[("domain", FactValue::Text(domain.clone()))]),
                snapshot.collected_at,
                findings,
            );
        }

        for row in &blocked_rows {
            let processes = row
                .client_process_names
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            if processes.is_empty() {
                push_batch2_finding(
                    "PB-D25",
                    Severity::Low,
                    SubjectKind::Domain,
                    domain.clone(),
                    fact_pairs(&[("domain", FactValue::Text(domain.clone()))]),
                    snapshot.collected_at,
                    findings,
                );
            } else if processes.len() >= 2 {
                push_batch2_finding(
                    "PB-D26",
                    Severity::Low,
                    SubjectKind::Domain,
                    domain.clone(),
                    fact_pairs(&[
                        ("domain", FactValue::Text(domain.clone())),
                        ("processes", FactValue::TextList(processes)),
                    ]),
                    snapshot.collected_at,
                    findings,
                );
            }
        }

        let blocked_hour: i64 = blocked_rows.iter().map(|row| row.count_last_hour).sum();
        if blocked_hour >= scaled_repeated_blocks_threshold {
            push_batch2_finding(
                "PB-D27",
                Severity::Low,
                SubjectKind::Domain,
                domain.clone(),
                fact_pairs(&[
                    ("blocked_count_hour", FactValue::Integer(blocked_hour)),
                    ("domain", FactValue::Text(domain.clone())),
                    (
                        "window_minutes",
                        FactValue::Integer(REPEATED_BLOCKS_WINDOW_MS / (60 * 1000)),
                    ),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }

    let distinct_blocked = by_domain
        .iter()
        .filter(|(_, rows)| rows.iter().any(|row| row.result == "blocked"))
        .count()
        .min(i64::MAX as usize) as i64;
    if distinct_blocked >= scaled_distinct_blocked_domains_threshold {
        push_batch2_finding(
            "PB-D28",
            Severity::Low,
            SubjectKind::System,
            "dns-many-blocked-domains",
            fact_pairs(&[(
                "distinct_blocked_domain_count",
                FactValue::Integer(distinct_blocked),
            )]),
            snapshot.collected_at,
            findings,
        );
    }

    let retained_count: i64 = queries.iter().map(|row| row.count).sum();
    let blocked_count: i64 = queries
        .iter()
        .filter(|row| row.result == "blocked")
        .map(|row| row.count)
        .sum();
    if retained_count >= BLOCKED_QUERY_SHARE_MIN_ROWS {
        let percent = blocked_count.saturating_mul(100) / retained_count;
        if percent >= scaled_blocked_query_share_min_percent {
            push_batch2_finding(
                "PB-D29",
                Severity::Low,
                SubjectKind::System,
                "dns-large-blocked-share",
                fact_pairs(&[
                    ("blocked_percent", FactValue::Integer(percent)),
                    ("retained_query_count", FactValue::Integer(retained_count)),
                ]),
                snapshot.collected_at,
                findings,
            );
        }
    }
}

fn network_device_fact_map(device: &CollectedNetworkDevice) -> FactMap {
    fact_pairs(&[
        ("device_name", FactValue::Text(device.display_or_id())),
        ("device_id", FactValue::Text(device.id.clone())),
        ("address", FactValue::Text(first_address(device))),
        ("ip", FactValue::Text(first_address(device))),
        (
            "mac",
            FactValue::Text(crate::network::normalize_mac(&device.mac)),
        ),
    ])
}

fn push_device_finding(
    kind: &str,
    severity: Severity,
    device: &CollectedNetworkDevice,
    facts: FactMap,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    push_batch2_finding(
        kind,
        severity,
        SubjectKind::Device,
        device.id.clone(),
        facts,
        now,
        findings,
    );
}

fn unknown_vendor_text(vendor: &str) -> bool {
    let value = vendor.trim();
    value.is_empty()
        || value.eq_ignore_ascii_case("unknown")
        || value.eq_ignore_ascii_case("unknown vendor")
}

fn normalized_hostname(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn evaluate_network_inventory_findings_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_gateway_kind_min_confidence =
        scale_inverse(GATEWAY_KIND_MIN_CONFIDENCE, sensitivity);
    let scaled_low_device_kind_confidence = scale_inverse(LOW_DEVICE_KIND_CONFIDENCE, sensitivity);
    let scaled_many_mdns_services_threshold =
        scale_direct(MANY_MDNS_SERVICES_THRESHOLD, sensitivity);
    let now = snapshot.collected_at;
    let devices = collected_network_devices(snapshot);
    let gateways = devices
        .iter()
        .filter(|device| device.gateway)
        .collect::<Vec<_>>();

    for gateway in &gateways {
        if unknown_vendor_text(&gateway.vendor) {
            let mut facts = network_device_fact_map(gateway);
            put_fact(
                &mut facts,
                "mac",
                FactValue::Text(crate::network::normalize_mac(&gateway.mac)),
            );
            push_device_finding("PB-N06", Severity::Low, gateway, facts, now, findings);
        }
        if gateway.kind != "router" || gateway.confidence < scaled_gateway_kind_min_confidence {
            let mut facts = network_device_fact_map(gateway);
            put_fact(
                &mut facts,
                "device_kind",
                FactValue::Text(gateway.kind.clone()),
            );
            put_fact(
                &mut facts,
                "confidence",
                FactValue::Integer(gateway.confidence),
            );
            push_device_finding("PB-N07", Severity::Low, gateway, facts, now, findings);
        }
    }

    if gateways.len() >= 2 {
        let mut facts = fact_pairs(&[(
            "gateway_count",
            FactValue::Integer(gateways.len().min(i64::MAX as usize) as i64),
        )]);
        if let Some(gateway) = gateways.first() {
            put_fact(&mut facts, "device_id", FactValue::Text(gateway.id.clone()));
        }
        push_batch2_finding(
            "PB-N08",
            Severity::Medium,
            SubjectKind::System,
            "network.multiple-gateways",
            facts,
            now,
            findings,
        );
    } else if !devices.is_empty() && gateways.is_empty() {
        let mut facts = FactMap::new();
        if let Some(device) = devices.first() {
            put_fact(&mut facts, "device_id", FactValue::Text(device.id.clone()));
        }
        push_batch2_finding(
            "PB-N09",
            Severity::Low,
            SubjectKind::System,
            "network.no-visible-gateway",
            facts,
            now,
            findings,
        );
    }

    for device in &devices {
        if device.online
            && !device.gateway
            && crate::network::normalize_mac(&device.mac).is_empty()
            && !device.addresses().is_empty()
        {
            push_device_finding(
                "PB-N10",
                Severity::Low,
                device,
                network_device_fact_map(device),
                now,
                findings,
            );
        }
        if device.online && device.hostname.trim().is_empty() && device.mdns_name.trim().is_empty()
        {
            push_device_finding(
                "PB-N11",
                Severity::Low,
                device,
                network_device_fact_map(device),
                now,
                findings,
            );
        }
        if device.online && device.kind == "unknown" && device.user_label.trim().is_empty() {
            push_device_finding(
                "PB-N12",
                Severity::Medium,
                device,
                network_device_fact_map(device),
                now,
                findings,
            );
        }
        if device.online
            && device.user_kind.trim().is_empty()
            && device.confidence < scaled_low_device_kind_confidence
        {
            let mut facts = network_device_fact_map(device);
            put_fact(
                &mut facts,
                "device_kind",
                FactValue::Text(device.kind.clone()),
            );
            put_fact(
                &mut facts,
                "confidence",
                FactValue::Integer(device.confidence),
            );
            push_device_finding("PB-N13", Severity::Low, device, facts, now, findings);
        }
    }

    for (left_index, left) in devices.iter().enumerate() {
        let left_hostname = normalized_hostname(&left.hostname);
        if !left.online || left_hostname.is_empty() {
            continue;
        }
        for right in devices.iter().skip(left_index + 1) {
            let right_hostname = normalized_hostname(&right.hostname);
            if !right.online || right_hostname.is_empty() || right_hostname != left_hostname {
                continue;
            }
            let (first, second) = if left.id <= right.id {
                (left, right)
            } else {
                (right, left)
            };
            let mut facts = fact_pairs(&[
                ("device_name", FactValue::Text(first.display_or_id())),
                ("other_device_name", FactValue::Text(second.display_or_id())),
                ("hostname", FactValue::Text(left_hostname.clone())),
                ("device_id", FactValue::Text(first.id.clone())),
                ("other_device_id", FactValue::Text(second.id.clone())),
            ]);
            put_fact(&mut facts, "address", FactValue::Text(first_address(first)));
            push_batch2_finding(
                "PB-N14",
                Severity::Medium,
                SubjectKind::Device,
                format!(
                    "shared-hostname:{}:{}:{}",
                    left_hostname, first.id, second.id
                ),
                facts,
                now,
                findings,
            );
        }
    }

    const SERVICE_PORT_CARDS: [(i64, &str, Severity); 8] = [
        (22, "PB-N15", Severity::Medium),
        (80, "PB-N16", Severity::Medium),
        (443, "PB-N17", Severity::Low),
        (445, "PB-N18", Severity::Medium),
        (548, "PB-N19", Severity::Medium),
        (631, "PB-N20", Severity::Low),
        (9100, "PB-N21", Severity::Medium),
        (554, "PB-N22", Severity::Medium),
    ];
    for device in &devices {
        for (port, kind, severity) in SERVICE_PORT_CARDS {
            if device.open_ports.contains(&port) {
                push_device_finding(
                    kind,
                    severity,
                    device,
                    network_device_fact_map(device),
                    now,
                    findings,
                );
            }
        }
        let service_count = device.mdns_services.len().min(i64::MAX as usize) as i64;
        if service_count >= scaled_many_mdns_services_threshold {
            let mut facts = network_device_fact_map(device);
            put_fact(
                &mut facts,
                "mdns_service_count",
                FactValue::Integer(service_count),
            );
            push_device_finding("PB-N23", Severity::Low, device, facts, now, findings);
        }
        if device.ipv4_addresses.len() >= 2 {
            let mut facts = network_device_fact_map(device);
            put_fact(
                &mut facts,
                "ipv4_address_count",
                FactValue::Integer(device.ipv4_addresses.len().min(i64::MAX as usize) as i64),
            );
            put_fact(
                &mut facts,
                "addresses",
                FactValue::TextList(device.ipv4_addresses.clone()),
            );
            push_device_finding("PB-N25", Severity::Low, device, facts, now, findings);
        }
    }

    let device_count = devices.len();
    if device_count == snm_core::MAX_NETWORK_INVENTORY_DEVICES {
        let mut facts = fact_pairs(&[(
            "network_device_count",
            FactValue::Integer(device_count.min(i64::MAX as usize) as i64),
        )]);
        if let Some(device) = devices.first() {
            put_fact(&mut facts, "device_id", FactValue::Text(device.id.clone()));
        }
        push_batch2_finding(
            "PB-N24",
            Severity::Low,
            SubjectKind::System,
            "network.inventory-capacity",
            facts,
            now,
            findings,
        );
    }
}

#[derive(Clone, Debug)]
struct CollectedTlsScope {
    id: String,
    enabled: bool,
    kind: String,
    action: String,
    value: String,
    ports: Vec<String>,
}

fn collected_tls_scopes(snapshot: &FactSnapshot) -> Vec<CollectedTlsScope> {
    let mut scopes = scoped_rows(snapshot, "tls_scope")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            (!id.is_empty()).then_some(CollectedTlsScope {
                id: id.to_string(),
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                kind: text_field(&fields, "kind").unwrap_or_default().to_string(),
                action: text_field(&fields, "action")
                    .unwrap_or_default()
                    .to_string(),
                value: text_field(&fields, "value").unwrap_or_default().to_string(),
                ports: text_list_field(&fields, "ports"),
            })
        })
        .collect::<Vec<_>>();
    scopes.sort_by(|left, right| left.id.cmp(&right.id));
    scopes
}

fn tls_domain_within(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn tls_domains_overlap(left: &str, right: &str) -> bool {
    let left = snm_core::normalize_tls_domain(left);
    let right = snm_core::normalize_tls_domain(right);
    !left.is_empty()
        && !right.is_empty()
        && (tls_domain_within(&left, &right) || tls_domain_within(&right, &left))
}

fn evaluate_tls_findings_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_tls_ca_renewal_warning_days =
        scale_inverse(TLS_CA_RENEWAL_WARNING_DAYS, sensitivity);
    let now = snapshot.collected_at;
    let enabled = singleton_bool(snapshot, "tls", "enabled") == Some(true);
    if enabled && singleton_bool(snapshot, "tls", "implementation_available") == Some(false) {
        push_batch2_finding(
            "PB-L04",
            Severity::High,
            SubjectKind::Service,
            "tls-inspection",
            FactMap::new(),
            now,
            findings,
        );
    }
    if enabled && singleton_bool(snapshot, "tls", "proxy_running") == Some(false) {
        push_batch2_finding(
            "PB-L05",
            Severity::High,
            SubjectKind::Service,
            "tls-inspection-proxy",
            FactMap::new(),
            now,
            findings,
        );
    }
    if enabled && singleton_bool(snapshot, "tls", "ca_present") == Some(false) {
        push_batch2_finding(
            "PB-L06",
            Severity::High,
            SubjectKind::Service,
            "tls-local-certificate",
            FactMap::new(),
            now,
            findings,
        );
    }
    if enabled
        && singleton_bool(snapshot, "tls", "ca_present") == Some(true)
        && let Some(days_remaining) = singleton_integer(snapshot, "tls", "ca_days_remaining")
    {
        if days_remaining < 0 {
            push_batch2_finding(
                "PB-L07",
                Severity::High,
                SubjectKind::Service,
                "tls-local-certificate",
                fact_pairs(&[("days", FactValue::Integer(days_remaining.saturating_abs()))]),
                now,
                findings,
            );
        } else if days_remaining < scaled_tls_ca_renewal_warning_days {
            push_batch2_finding(
                "PB-L08",
                Severity::Medium,
                SubjectKind::Service,
                "tls-local-certificate",
                fact_pairs(&[("days", FactValue::Integer(days_remaining))]),
                now,
                findings,
            );
        }
    }
    if let Some(error) =
        singleton_text(snapshot, "tls", "last_error").filter(|error| !error.trim().is_empty())
    {
        push_batch2_finding(
            "PB-L09",
            Severity::Medium,
            SubjectKind::Service,
            "tls-inspection",
            fact_pairs(&[("error", FactValue::Text(error.to_string()))]),
            now,
            findings,
        );
    }

    let scopes = collected_tls_scopes(snapshot);
    for scope in &scopes {
        if scope.enabled
            && scope.kind == "domain"
            && scope.action == "inspect"
            && scope.ports.is_empty()
        {
            push_batch2_finding(
                "PB-L10",
                Severity::Medium,
                SubjectKind::Domain,
                format!("tls-inspect-all-ports:{}", scope.value),
                fact_pairs(&[("domain", FactValue::Text(scope.value.clone()))]),
                now,
                findings,
            );
        }
    }
    for pass in scopes
        .iter()
        .filter(|scope| scope.enabled && scope.kind == "domain" && scope.action == "pass_through")
    {
        for inspect in scopes
            .iter()
            .filter(|scope| scope.enabled && scope.kind == "domain" && scope.action == "inspect")
        {
            if !tls_domains_overlap(&pass.value, &inspect.value) {
                continue;
            }
            push_batch2_finding(
                "PB-L11",
                Severity::Medium,
                SubjectKind::Domain,
                format!("tls-scope-overlap:{}:{}", pass.id, inspect.id),
                fact_pairs(&[
                    ("domain", FactValue::Text(pass.value.clone())),
                    ("inspect_domain", FactValue::Text(inspect.value.clone())),
                ]),
                now,
                findings,
            );
        }
    }

    if scopes.len() == snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES {
        push_batch2_finding(
            "PB-L12",
            Severity::Low,
            SubjectKind::System,
            "tls.scope-capacity",
            fact_pairs(&[(
                "tls_scope_count",
                FactValue::Integer(scopes.len().min(i64::MAX as usize) as i64),
            )]),
            now,
            findings,
        );
    }
    if let Some(omitted) =
        singleton_integer(snapshot, "tls", "flow_rows_truncated").filter(|omitted| *omitted > 0)
    {
        push_batch2_finding(
            "PB-L13",
            Severity::Low,
            SubjectKind::System,
            "tls.flow-evidence-truncated",
            fact_pairs(&[("omitted_tls_flow_row_count", FactValue::Integer(omitted))]),
            now,
            findings,
        );
    }
}

#[derive(Clone, Debug)]
struct CollectedDnsQueryEvent {
    row_index: i64,
    timestamp_ms: u64,
    name: String,
    query_type: String,
    result: String,
    app_key: Option<String>,
    lookalike_catalog_domain: Option<String>,
}

fn collected_dns_query_events(snapshot: &FactSnapshot) -> Vec<CollectedDnsQueryEvent> {
    let mut events = scoped_rows(snapshot, "adblock_query_event")
        .into_values()
        .filter_map(|fields| {
            let timestamp_ms =
                integer_field(&fields, "timestamp").and_then(|value| u64::try_from(value).ok())?;
            let name = text_field(&fields, "name")?.trim().to_string();
            if name.is_empty() {
                return None;
            }
            let app_key = text_field(&fields, "app_key")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            Some(CollectedDnsQueryEvent {
                row_index: integer_field(&fields, "row_index").unwrap_or(0),
                timestamp_ms,
                name,
                query_type: text_field(&fields, "query_type")
                    .unwrap_or_default()
                    .to_string(),
                result: text_field(&fields, "result")
                    .unwrap_or_default()
                    .to_string(),
                app_key,
                lookalike_catalog_domain: text_field(&fields, "lookalike_catalog_domain")
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
            })
        })
        .collect::<Vec<_>>();
    events.sort_by(|left, right| {
        right
            .timestamp_ms
            .cmp(&left.timestamp_ms)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.row_index.cmp(&right.row_index))
    });
    events
}

#[derive(Clone, Debug)]
struct CollectedDnsCatalogApp {
    display: String,
    process_name: String,
    exe: String,
    catalog_matched: bool,
    catalog_category: String,
    catalog_background_class: String,
    expected_domain_suffixes: Vec<String>,
    expected_domain_suffixes_truncated: bool,
}

fn collected_dns_catalog_apps(snapshot: &FactSnapshot) -> BTreeMap<String, CollectedDnsCatalogApp> {
    scoped_rows(snapshot, "dns_app_catalog")
        .into_values()
        .filter_map(|fields| {
            let app_key = text_field(&fields, "app_key")?.trim().to_string();
            if app_key.is_empty() {
                return None;
            }
            Some((
                app_key.clone(),
                CollectedDnsCatalogApp {
                    display: text_field(&fields, "display")
                        .unwrap_or_default()
                        .to_string(),
                    process_name: text_field(&fields, "process_name")
                        .unwrap_or_default()
                        .to_string(),
                    exe: text_field(&fields, "exe").unwrap_or_default().to_string(),
                    catalog_matched: bool_field(&fields, "catalog_matched").unwrap_or(false),
                    catalog_category: text_field(&fields, "catalog_category")
                        .unwrap_or_default()
                        .to_string(),
                    catalog_background_class: text_field(&fields, "catalog_background_class")
                        .unwrap_or_default()
                        .to_string(),
                    expected_domain_suffixes: text_list_field(&fields, "expected_domain_suffixes"),
                    expected_domain_suffixes_truncated: bool_field(
                        &fields,
                        "expected_domain_suffixes_truncated",
                    )
                    .unwrap_or(false),
                },
            ))
        })
        .collect()
}

fn dns_query_observations(events: &[CollectedDnsQueryEvent]) -> Vec<DnsQueryObservation<'_>> {
    events
        .iter()
        .map(|event| DnsQueryObservation {
            timestamp_ms: event.timestamp_ms,
            name: event.name.as_str(),
            query_type: event.query_type.as_str(),
            result: event.result.as_str(),
            app_key: event.app_key.as_deref(),
        })
        .collect()
}

fn dns_catalog_filtered_observations<'a>(
    observations: &[DnsQueryObservation<'a>],
    catalog_apps: &BTreeMap<String, CollectedDnsCatalogApp>,
    exclude_mail_txt: bool,
) -> Vec<DnsQueryObservation<'a>> {
    observations
        .iter()
        .copied()
        .filter(|observation| {
            let Some(app_key) = observation.app_key else {
                return false;
            };
            let Some(metadata) = catalog_apps.get(app_key) else {
                return false;
            };
            if metadata.expected_domain_suffixes_truncated {
                return false;
            }
            if dns_name_matches_any_suffix(
                observation.name,
                metadata.expected_domain_suffixes.iter().map(String::as_str),
            ) {
                return false;
            }
            !(exclude_mail_txt
                && observation.query_type.trim().eq_ignore_ascii_case("TXT")
                && metadata
                    .catalog_category
                    .trim()
                    .eq_ignore_ascii_case("email"))
        })
        .collect()
}

fn scaled_usize_threshold(value: i64, sensitivity: AssistantSensitivity) -> usize {
    usize::try_from(scale_direct(value, sensitivity)).unwrap_or(usize::MAX)
}

fn dns_behavior_window_minutes(window_ms: u64) -> i64 {
    (window_ms / 60_000).min(i64::MAX as u64) as i64
}

fn put_dns_app_facts(
    facts: &mut FactMap,
    app_key: &str,
    catalog_apps: &BTreeMap<String, CollectedDnsCatalogApp>,
) {
    put_fact(facts, "app_key", FactValue::Text(app_key.to_string()));
    if let Some(metadata) = catalog_apps.get(app_key) {
        let display = if metadata.display.is_empty() {
            app_key
        } else {
            metadata.display.as_str()
        };
        put_fact(facts, "app", FactValue::Text(display.to_string()));
        if !metadata.display.is_empty() {
            put_fact(
                facts,
                "app_display",
                FactValue::Text(metadata.display.clone()),
            );
        }
        if !metadata.process_name.is_empty() {
            put_fact(
                facts,
                "process_name",
                FactValue::Text(metadata.process_name.clone()),
            );
        }
        if !metadata.exe.is_empty() {
            put_fact(facts, "exe", FactValue::Text(metadata.exe.clone()));
        }
        put_fact(
            facts,
            "catalog_matched",
            FactValue::Boolean(metadata.catalog_matched),
        );
        if !metadata.catalog_category.is_empty() {
            put_fact(
                facts,
                "catalog_category",
                FactValue::Text(metadata.catalog_category.clone()),
            );
        }
        if !metadata.catalog_background_class.is_empty() {
            put_fact(
                facts,
                "catalog_background_class",
                FactValue::Text(metadata.catalog_background_class.clone()),
            );
        }
    } else {
        put_fact(facts, "app", FactValue::Text(app_key.to_string()));
    }
}

#[derive(Clone, Debug)]
struct CollectedLiveConnection {
    connection_key: String,
    app_key: String,
    app: String,
    destination: String,
    port: u16,
    start_time_ms: Option<i64>,
}

fn collected_live_connections(snapshot: &FactSnapshot) -> Vec<CollectedLiveConnection> {
    scoped_rows(snapshot, "live_connection")
        .into_values()
        .filter_map(|fields| {
            let connection_key = text_field(&fields, "connection_key")?.to_string();
            if connection_key.is_empty() {
                return None;
            }
            let start_time_ms = if bool_field(&fields, "start_time_known").unwrap_or(false) {
                integer_field(&fields, "start_time_ms")
            } else {
                None
            };
            let port = integer_field(&fields, "port").and_then(|port| u16::try_from(port).ok())?;
            Some(CollectedLiveConnection {
                connection_key,
                app_key: text_field(&fields, "app_key")
                    .unwrap_or_default()
                    .to_string(),
                app: text_field(&fields, "app").unwrap_or_default().to_string(),
                destination: text_field(&fields, "destination")
                    .unwrap_or_default()
                    .to_string(),
                port,
                start_time_ms,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedNetworkActiveConnection {
    first_observed_ms: i64,
    app_key: String,
    remote_ip: String,
    country: String,
}

fn collected_network_active_connections(
    snapshot: &FactSnapshot,
) -> Vec<CollectedNetworkActiveConnection> {
    scoped_rows(snapshot, "network_active_connection")
        .into_values()
        .filter_map(|fields| {
            let connection_key = text_field(&fields, "connection_key")?.to_string();
            if connection_key.is_empty() {
                return None;
            }
            integer_field(&fields, "remote_port").and_then(|port| u16::try_from(port).ok())?;
            Some(CollectedNetworkActiveConnection {
                first_observed_ms: integer_field(&fields, "first_observed_ms")?,
                app_key: text_field(&fields, "app_key")
                    .unwrap_or_default()
                    .to_string(),
                remote_ip: text_field(&fields, "remote_ip")
                    .unwrap_or_default()
                    .to_string(),
                country: text_field(&fields, "country")
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedNetworkDeviceHistory {
    mac: String,
    last_ip: String,
    last_seen_ms: i64,
}

fn collected_network_device_history(snapshot: &FactSnapshot) -> Vec<CollectedNetworkDeviceHistory> {
    scoped_rows(snapshot, "network_device_history")
        .into_values()
        .filter_map(|fields| {
            let mac = text_field(&fields, "mac")?.to_string();
            if mac.is_empty() {
                return None;
            }
            Some(CollectedNetworkDeviceHistory {
                mac,
                last_ip: text_field(&fields, "last_ip")
                    .unwrap_or_default()
                    .to_string(),
                last_seen_ms: integer_field(&fields, "last_seen_ms")?,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedNetworkDeviceTransition {
    mac: String,
    previous_ip: String,
    current_ip: String,
    previous_ports: Vec<u16>,
    current_ports: Vec<u16>,
}

fn collected_network_device_transitions(
    snapshot: &FactSnapshot,
) -> Vec<CollectedNetworkDeviceTransition> {
    scoped_rows(snapshot, "network_device_transition")
        .into_values()
        .filter_map(|fields| {
            let mac = text_field(&fields, "mac")?.to_string();
            if mac.is_empty() {
                return None;
            }
            let ports = |name: &str| {
                integer_list_field(&fields, name)
                    .into_iter()
                    .filter_map(|port| u16::try_from(port).ok())
                    .collect::<Vec<_>>()
            };
            Some(CollectedNetworkDeviceTransition {
                mac,
                previous_ip: text_field(&fields, "previous_ip")
                    .unwrap_or_default()
                    .to_string(),
                current_ip: text_field(&fields, "current_ip")
                    .unwrap_or_default()
                    .to_string(),
                previous_ports: ports("previous_ports"),
                current_ports: ports("current_ports"),
            })
        })
        .collect()
}

fn app_display_map(snapshot: &FactSnapshot) -> BTreeMap<String, String> {
    let mut displays = BTreeMap::new();
    for item in collected_scorecard_items(snapshot) {
        if item.app_key.is_empty() || displays.contains_key(&item.app_key) {
            continue;
        }
        let display = if item.app_display.is_empty() {
            item.app_key.clone()
        } else {
            item.app_display.clone()
        };
        displays.insert(item.app_key, display);
    }
    displays
}

fn display_for_app(displays: &BTreeMap<String, String>, app_key: &str, fallback: &str) -> String {
    displays
        .get(app_key)
        .filter(|display| !display.is_empty())
        .cloned()
        .or_else(|| (!fallback.is_empty()).then(|| fallback.to_string()))
        .unwrap_or_else(|| app_key.to_string())
}

fn put_batch3_app_facts(
    facts: &mut FactMap,
    displays: &BTreeMap<String, String>,
    app_key: &str,
    fallback: &str,
) {
    put_fact(
        facts,
        "app",
        FactValue::Text(display_for_app(displays, app_key, fallback)),
    );
    put_fact(facts, "app_key", FactValue::Text(app_key.to_string()));
}

fn device_identity_for_mac(
    devices: &[CollectedNetworkDevice],
    mac: &str,
    fallback_address: &str,
) -> (String, String) {
    let normalized = crate::network::normalize_mac(mac);
    if let Some(device) = devices.iter().find(|device| {
        !normalized.is_empty() && crate::network::normalize_mac(&device.mac) == normalized
    }) {
        return (device.id.clone(), device.display_or_id());
    }
    let id = if normalized.is_empty() {
        format!("device:{mac}")
    } else {
        format!("mac:{normalized}")
    };
    let display = if fallback_address.is_empty() {
        mac.to_string()
    } else {
        format!("{mac} ({fallback_address})")
    };
    (id, display)
}

fn live_connection_counting_is_complete(snapshot: &FactSnapshot) -> bool {
    singleton_integer(snapshot, "live_connection", "omitted_connection_count") == Some(0)
        && singleton_integer(snapshot, "live_connection", "rows_truncated") == Some(0)
}

fn evaluate_network_device_batch3(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let live_connections = collected_live_connections(snapshot);
    let displays = app_display_map(snapshot);
    let scorecard_items = collected_scorecard_items(snapshot);

    // PB-K01. The collector currently has no exact kernel socket creation
    // timestamp, so production rows carry start_time_known=false and this
    // evaluator remains unavailable rather than substituting first-monitor-
    // observation evidence. The exact-time path is exercised by fixtures and
    // stays ready for a platform collector that can prove creation time.
    let long_open_threshold_ms =
        scale_direct(LONG_OPEN_CONNECTION_THRESHOLD_MS, sensitivity).max(0) as u64;
    let always_on_apps = scorecard_items
        .iter()
        .filter(|item| {
            item.catalog_background_class
                .eq_ignore_ascii_case("always-on")
        })
        .map(|item| item.app_key.clone())
        .collect::<BTreeSet<_>>();
    let scorecard_items_complete =
        singleton_integer(snapshot, "scorecard", "item_rows_truncated") == Some(0);
    for connection in &live_connections {
        if !scorecard_items_complete {
            break;
        }
        let start_time = connection
            .start_time_ms
            .map_or(ConnectionStartTime::Unknown, |unix_ms| {
                ConnectionStartTime::Known { unix_ms }
            });
        let always_connected_exclusion = always_on_apps.contains(&connection.app_key);
        let LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms } =
            assess_long_open_connection(
                start_time,
                snapshot.collected_at.0,
                long_open_threshold_ms,
                always_connected_exclusion,
            )
        else {
            continue;
        };
        let mut facts = FactMap::new();
        put_batch3_app_facts(&mut facts, &displays, &connection.app_key, &connection.app);
        put_fact(
            &mut facts,
            "destination",
            FactValue::Text(connection.destination.clone()),
        );
        put_fact(&mut facts, "duration", FactValue::DurationMs(elapsed_ms));
        put_fact(
            &mut facts,
            "port",
            FactValue::Integer(i64::from(connection.port)),
        );
        put_fact(
            &mut facts,
            "connection_key",
            FactValue::Text(connection.connection_key.clone()),
        );
        put_fact(
            &mut facts,
            "exact_start_time_available",
            FactValue::Boolean(true),
        );
        if let Some(finding) = make_finding(
            "PB-K01",
            Severity::Low,
            SubjectKind::App,
            format!("{}|{}", connection.app_key, connection.connection_key),
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }

    // PB-K02. Exact grouped counts are suppressed when the bounded projection
    // omitted rows; partial data must never be treated as a complete count.
    if live_connection_counting_is_complete(snapshot) {
        let threshold = scaled_usize_threshold(PARALLEL_CONNECTIONS_THRESHOLD, sensitivity);
        let endpoints = live_connections
            .iter()
            .map(|connection| OpenConnectionEndpoint {
                app_key: connection.app_key.as_str(),
                destination: connection.destination.as_str(),
                port: connection.port,
            });
        for count in parallel_connection_counts_reaching(endpoints, threshold) {
            let fallback = live_connections
                .iter()
                .find(|connection| connection.app_key == count.app_key)
                .map_or("", |connection| connection.app.as_str());
            let mut facts = FactMap::new();
            put_batch3_app_facts(&mut facts, &displays, count.app_key, fallback);
            put_fact(
                &mut facts,
                "destination",
                FactValue::Text(count.destination.to_string()),
            );
            put_fact(
                &mut facts,
                "count",
                FactValue::Integer(count.count.min(i64::MAX as usize) as i64),
            );
            put_fact(
                &mut facts,
                "port",
                FactValue::Integer(i64::from(count.port)),
            );
            if let Some(finding) = make_finding(
                "PB-K02",
                Severity::Medium,
                SubjectKind::App,
                format!("{}|{}|{}", count.app_key, count.destination, count.port),
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }

    // PB-K03. Store B may already contain the country when an earlier
    // ingestion batch flushed before review. The detector extension accepts
    // that row only when its first-seen timestamp exactly equals the active connection's first
    // monitor observation, proving this active row is the first-connection
    // evidence rather than relabelling an older country as new.
    let active_connections = collected_network_active_connections(snapshot);
    if !active_connections.is_empty() {
        let history_since_ms = exact_integer(snapshot, "history_since_ms");
        let history_age_ms = scale_direct(NETWORK_HISTORY_MIN_AGE_MS, sensitivity).max(0) as u64;
        let country_rows = scoped_rows(snapshot, "network_country")
            .into_values()
            .filter_map(|fields| {
                Some((
                    text_field(&fields, "country")?.to_string(),
                    integer_field(&fields, "first_seen_ms")?,
                ))
            })
            .collect::<Vec<_>>();
        let app_first_seen = scoped_rows(snapshot, "network_app")
            .into_values()
            .filter_map(|fields| {
                Some((
                    text_field(&fields, "app_key")?.to_string(),
                    integer_field(&fields, "first_ever_seen_ms")?,
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let mut emitted = BTreeSet::new();
        for connection in &active_connections {
            if connection.country.is_empty()
                || connection.app_key.is_empty()
                || !emitted.insert((connection.app_key.clone(), connection.country.clone()))
            {
                continue;
            }
            let country_records =
                country_rows
                    .iter()
                    .map(|(country, first_seen_ms)| CountryFirstSeenRecord {
                        country: country.as_str(),
                        first_seen_ms: *first_seen_ms,
                    });
            let assessment = assess_first_seen_country_observation(
                country_records,
                &connection.country,
                connection.first_observed_ms,
                history_since_ms,
                snapshot.collected_at.0,
                history_age_ms,
            );
            if assessment != FirstSeenCountryAssessment::NewCountry {
                continue;
            }
            let Some(app_first_seen_ms) = app_first_seen.get(&connection.app_key).copied() else {
                continue;
            };
            let app_age_ms = snapshot
                .collected_at
                .0
                .saturating_sub(app_first_seen_ms)
                .max(0) as u64;
            if app_age_ms < history_age_ms {
                continue;
            }
            let mut facts = FactMap::new();
            put_batch3_app_facts(&mut facts, &displays, &connection.app_key, "");
            put_fact(
                &mut facts,
                "country",
                FactValue::Text(connection.country.clone()),
            );
            put_fact(
                &mut facts,
                "destination",
                FactValue::Text(connection.remote_ip.clone()),
            );
            put_fact(
                &mut facts,
                "first_observed_ms",
                FactValue::TimestampUnixMs(connection.first_observed_ms),
            );
            if let Some(finding) = make_finding(
                "PB-K03",
                Severity::Low,
                SubjectKind::App,
                format!("{}|{}", connection.app_key, connection.country),
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }

    // PB-K04 is intentionally High-sensitivity-only, matching the approved
    // card and the Y05 weak-evidence pattern.
    if sensitivity == AssistantSensitivity::High
        && live_connection_counting_is_complete(snapshot)
        && singleton_integer(snapshot, "dns_cache", "rows_truncated") == Some(0)
    {
        let threshold = scaled_usize_threshold(NO_RECORDED_NAME_DISTINCT_THRESHOLD, sensitivity);
        let entries = live_connections
            .iter()
            .map(|connection| AppDestinationRecord {
                app_key: connection.app_key.as_str(),
                destination: connection.destination.as_str(),
            });
        let named = scoped_rows(snapshot, "dns_cache_entry")
            .into_values()
            .filter_map(|fields| text_field(&fields, "ip"))
            .collect::<Vec<_>>();
        for count in no_recorded_name_counts_reaching(entries, named.iter().copied(), threshold) {
            let fallback = live_connections
                .iter()
                .find(|connection| connection.app_key == count.app_key)
                .map_or("", |connection| connection.app.as_str());
            let mut facts = FactMap::new();
            put_batch3_app_facts(&mut facts, &displays, count.app_key, fallback);
            put_fact(
                &mut facts,
                "count",
                FactValue::Integer(count.count().min(i64::MAX as usize) as i64),
            );
            put_fact(
                &mut facts,
                "destinations",
                FactValue::TextList(
                    count
                        .destinations
                        .iter()
                        .map(|destination| (*destination).to_string())
                        .collect(),
                ),
            );
            if let Some(finding) = make_finding(
                "PB-K04",
                Severity::Low,
                SubjectKind::App,
                count.app_key,
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }

    let devices = collected_network_devices(snapshot);
    let transitions = collected_network_device_transitions(snapshot);

    // PB-N26. Transitions are process-local evidence captured before Store B
    // overwrite; they are never reconstructed by comparing an already-updated
    // row with itself.
    for transition in &transitions {
        let added_ports = newly_open_ports(&transition.previous_ports, &transition.current_ports);
        if added_ports.is_empty() {
            continue;
        }
        let (device_id, device_display) =
            device_identity_for_mac(&devices, &transition.mac, &transition.current_ip);
        for port in added_ports {
            let service = super::evidence::port_service_name(port, "tcp")
                .unwrap_or("unknown")
                .to_string();
            let mut facts = FactMap::new();
            put_fact(
                &mut facts,
                "device",
                FactValue::Text(device_display.clone()),
            );
            put_fact(&mut facts, "device_id", FactValue::Text(device_id.clone()));
            put_fact(
                &mut facts,
                "device_name",
                FactValue::Text(device_display.clone()),
            );
            put_fact(&mut facts, "mac", FactValue::Text(transition.mac.clone()));
            put_fact(
                &mut facts,
                "address",
                FactValue::Text(transition.current_ip.clone()),
            );
            put_fact(&mut facts, "port", FactValue::Integer(i64::from(port)));
            put_fact(&mut facts, "service", FactValue::Text(service));
            put_fact(
                &mut facts,
                "previous_ports",
                FactValue::IntegerList(
                    transition
                        .previous_ports
                        .iter()
                        .map(|port| i64::from(*port))
                        .collect(),
                ),
            );
            if let Some(finding) = make_finding(
                "PB-N26",
                Severity::Medium,
                SubjectKind::Device,
                format!("{device_id}|{port}"),
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }

    // PB-N27. The existing forwarded-device rule shape is verified through the
    // typed match_by/direction fields before matching. mac-match rules keep an
    // IP snapshot rather than matching that snapshot, so they are excluded
    // instead of being misreported as stale address matches.
    let rules = collected_forwarded_rules(snapshot);
    for transition in &transitions {
        if same_ip_text(&transition.previous_ip, &transition.current_ip) {
            continue;
        }
        for rule in rules
            .iter()
            .filter(|rule| forwarded_rule_active(rule, snapshot.collected_at))
        {
            // A MAC-matched rule can retain old IP text as a creation-time
            // snapshot, but it continues to match the device by MAC. Only an
            // IP-matched rule can stop applying because the address changed.
            if rule.match_by == "mac" {
                continue;
            }
            let device_addresses = rule
                .device_ips
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let shape = ForwardingRuleAddressShape {
                rule_id: rule.id.as_str(),
                device_addresses: device_addresses.as_slice(),
                match_by: match rule.match_by.as_str() {
                    "mac" => ForwardingRuleMatchBy::Mac,
                    _ => ForwardingRuleMatchBy::Ip,
                },
                direction: match rule.direction.as_str() {
                    "to" => ForwardingRuleDirection::To,
                    "both" => ForwardingRuleDirection::Both,
                    _ => ForwardingRuleDirection::From,
                },
                enabled: rule.enabled,
            };
            for stale_rule in forwarding_rules_referencing_old_device_address(
                &transition.previous_ip,
                &transition.current_ip,
                [shape],
            ) {
                let (device_id, device_display) =
                    device_identity_for_mac(&devices, &transition.mac, &transition.current_ip);
                let rule_display = if rule.display.is_empty() {
                    rule.id.clone()
                } else {
                    rule.display.clone()
                };
                let mut facts = FactMap::new();
                put_fact(
                    &mut facts,
                    "device",
                    FactValue::Text(device_display.clone()),
                );
                put_fact(&mut facts, "device_id", FactValue::Text(device_id.clone()));
                put_fact(&mut facts, "device_name", FactValue::Text(device_display));
                put_fact(&mut facts, "mac", FactValue::Text(transition.mac.clone()));
                put_fact(
                    &mut facts,
                    "old_ip",
                    FactValue::Text(transition.previous_ip.clone()),
                );
                put_fact(
                    &mut facts,
                    "new_ip",
                    FactValue::Text(transition.current_ip.clone()),
                );
                put_fact(
                    &mut facts,
                    "address",
                    FactValue::Text(transition.current_ip.clone()),
                );
                put_fact(&mut facts, "rule", FactValue::Text(rule_display));
                put_fact(&mut facts, "rule_id", FactValue::Text(rule.id.clone()));
                put_fact(
                    &mut facts,
                    "rule_match_by",
                    FactValue::Text(rule.match_by.clone()),
                );
                put_fact(
                    &mut facts,
                    "address_reference_kind",
                    FactValue::Text(
                        match stale_rule.reference_kind {
                            ForwardingRuleAddressReferenceKind::IpMatch => "ip_match",
                            ForwardingRuleAddressReferenceKind::MacSnapshotOnly => {
                                "mac_snapshot_only"
                            }
                        }
                        .to_string(),
                    ),
                );
                put_fact(
                    &mut facts,
                    "also_references_new_address",
                    FactValue::Boolean(stale_rule.also_references_new_address),
                );
                if let Some(finding) = make_finding(
                    "PB-N27",
                    Severity::Medium,
                    SubjectKind::Device,
                    format!("{device_id}|{}", rule.id),
                    facts,
                    snapshot.collected_at,
                ) {
                    findings.push(finding);
                }
            }
        }
    }

    // PB-N28. Persisted device history can lag the currently visible inventory
    // until the bounded Store B flush, so a currently inventoried MAC is
    // explicit negative evidence and suppresses the stale-device finding.
    let device_records = collected_network_device_history(snapshot);
    let last_seen_records = device_records.iter().map(|device| DeviceLastSeenRecord {
        device_key: device.mac.as_str(),
        last_seen_ms: Some(device.last_seen_ms),
    });
    let unseen_threshold_ms = scale_direct(DEVICE_NOT_SEEN_THRESHOLD_MS, sensitivity).max(0) as u64;
    let current_inventory_complete =
        singleton_integer(snapshot, "network", "device_rows_truncated") == Some(0)
            && singleton_integer(snapshot, "network", "device_count")
                .is_some_and(|count| count < snm_core::MAX_NETWORK_INVENTORY_DEVICES as i64);
    for unseen in devices_unseen_for_at_least(
        last_seen_records,
        snapshot.collected_at.0,
        unseen_threshold_ms,
    ) {
        if !current_inventory_complete {
            continue;
        }
        if devices.iter().any(|device| {
            crate::network::normalize_mac(&device.mac)
                == crate::network::normalize_mac(unseen.device_key)
        }) {
            continue;
        }
        let history = device_records
            .iter()
            .find(|device| device.mac == unseen.device_key);
        let last_ip = history.map_or("", |device| device.last_ip.as_str());
        let (device_id, device_display) =
            device_identity_for_mac(&devices, unseen.device_key, last_ip);
        let mut facts = FactMap::new();
        put_fact(
            &mut facts,
            "device",
            FactValue::Text(device_display.clone()),
        );
        put_fact(&mut facts, "device_id", FactValue::Text(device_id.clone()));
        put_fact(&mut facts, "device_name", FactValue::Text(device_display));
        put_fact(
            &mut facts,
            "mac",
            FactValue::Text(unseen.device_key.to_string()),
        );
        put_fact(&mut facts, "address", FactValue::Text(last_ip.to_string()));
        put_fact(
            &mut facts,
            "days",
            FactValue::Integer(
                (unseen.unseen_for_ms / (DAY_MS as u64)).min(i64::MAX as u64) as i64,
            ),
        );
        put_fact(
            &mut facts,
            "last_seen_ms",
            FactValue::TimestampUnixMs(unseen.last_seen_ms),
        );
        if let Some(finding) = make_finding(
            "PB-N28",
            Severity::Low,
            SubjectKind::Device,
            device_id,
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
}

#[derive(Clone, Copy)]
struct DnsBehaviorEvalContext<'a> {
    catalog_apps: &'a BTreeMap<String, CollectedDnsCatalogApp>,
    window_ms: u64,
    collected_at: UnixMillis,
}

fn push_dns_behavior_app_finding(
    kind: &str,
    severity: Severity,
    app_key: &str,
    count: usize,
    context: DnsBehaviorEvalContext<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut facts = FactMap::new();
    put_dns_app_facts(&mut facts, app_key, context.catalog_apps);
    put_fact(&mut facts, "count", FactValue::Integer(count as i64));
    put_fact(
        &mut facts,
        "minutes",
        FactValue::Integer(dns_behavior_window_minutes(context.window_ms)),
    );
    if let Some(finding) = make_finding(
        kind,
        severity,
        SubjectKind::App,
        app_key,
        facts,
        context.collected_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_dns_behavior(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let events = collected_dns_query_events(snapshot);
    if events.is_empty() {
        return;
    }
    let observations = dns_query_observations(&events);
    let catalog_apps = collected_dns_catalog_apps(snapshot);
    let now_ms = snapshot.collected_at.0.max(0) as u64;
    // The approved card wording presents this evidence window as a fixed
    // sample-shape property; sensitivity scales the firing counts, not the
    // window length written into the cards.
    let window_ms = DNS_BEHAVIOR_WINDOW_MS.max(0) as u64;
    let expected_filtered = dns_catalog_filtered_observations(&observations, &catalog_apps, false);
    let dns_context = DnsBehaviorEvalContext {
        catalog_apps: &catalog_apps,
        window_ms,
        collected_at: snapshot.collected_at,
    };

    let long_threshold = scaled_usize_threshold(DNS_LONG_NAME_DISTINCT_THRESHOLD, sensitivity);
    for summary in long_name_counts_by_app(
        expected_filtered.iter().copied(),
        now_ms,
        window_ms,
        DNS_LONG_NAME_MIN_CHARS,
    ) {
        let DnsCountSubject::App(app_key) = summary.subject else {
            continue;
        };
        if summary.distinct_name_count() >= long_threshold {
            push_dns_behavior_app_finding(
                "PB-Y01",
                Severity::Medium,
                app_key,
                summary.distinct_name_count(),
                dns_context,
                findings,
            );
        }
    }

    let unusual_filtered = dns_catalog_filtered_observations(&observations, &catalog_apps, true);
    let unusual_threshold = scaled_usize_threshold(DNS_UNUSUAL_QUERY_TYPE_THRESHOLD, sensitivity);
    for summary in unusual_query_type_counts_by_app(
        unusual_filtered.iter().copied(),
        now_ms,
        window_ms,
        &["TXT", "NULL", "ANY"],
    ) {
        let DnsCountSubject::App(app_key) = summary.subject else {
            continue;
        };
        if summary.matching_queries >= unusual_threshold {
            push_dns_behavior_app_finding(
                "PB-Y02",
                Severity::Medium,
                app_key,
                summary.matching_queries,
                dns_context,
                findings,
            );
        }
    }

    let failing_threshold =
        scaled_usize_threshold(DNS_FAILING_LOOKUP_DISTINCT_THRESHOLD, sensitivity);
    for summary in failing_name_counts(
        observations.iter().copied(),
        now_ms,
        window_ms,
        &["NXDOMAIN"],
        DnsCountScope::PerApp,
    ) {
        let DnsCountSubject::App(app_key) = summary.subject else {
            continue;
        };
        if summary.distinct_name_count() < failing_threshold {
            continue;
        }
        let mut facts = FactMap::new();
        put_dns_app_facts(&mut facts, app_key, &catalog_apps);
        let scope = catalog_apps
            .get(app_key)
            .map(|metadata| metadata.display.as_str())
            .filter(|display| !display.is_empty())
            .unwrap_or(app_key);
        put_fact(&mut facts, "scope", FactValue::Text(scope.to_string()));
        put_fact(
            &mut facts,
            "count",
            FactValue::Integer(summary.distinct_name_count() as i64),
        );
        put_fact(
            &mut facts,
            "minutes",
            FactValue::Integer(dns_behavior_window_minutes(window_ms)),
        );
        if let Some(finding) = make_finding(
            "PB-Y03",
            Severity::Low,
            SubjectKind::App,
            app_key,
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }
    let unattributed_observations = observations
        .iter()
        .copied()
        .filter(|observation| observation.app_key.is_none());
    for summary in failing_name_counts(
        unattributed_observations,
        now_ms,
        window_ms,
        &["NXDOMAIN"],
        DnsCountScope::Computer,
    ) {
        if summary.distinct_name_count() < failing_threshold {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "scope", FactValue::Text("this computer".into()));
        put_fact(
            &mut facts,
            "count",
            FactValue::Integer(summary.distinct_name_count() as i64),
        );
        put_fact(
            &mut facts,
            "minutes",
            FactValue::Integer(dns_behavior_window_minutes(window_ms)),
        );
        if let Some(finding) = make_finding(
            "PB-Y03",
            Severity::Low,
            SubjectKind::System,
            "computer",
            facts,
            snapshot.collected_at,
        ) {
            findings.push(finding);
        }
    }

    let random_threshold = scaled_usize_threshold(DNS_RANDOM_NAME_DISTINCT_THRESHOLD, sensitivity);
    let minimum_entropy = DNS_RANDOM_MIN_ENTROPY_BITS_X100 as f64 / 100.0;
    let random_filtered = expected_filtered
        .iter()
        .copied()
        .filter(|observation| !dns_name_is_builtin_content_network(observation.name));
    for summary in random_looking_name_counts_by_app(
        random_filtered,
        now_ms,
        window_ms,
        DNS_RANDOM_MAIN_LABEL_MIN_CHARS,
        minimum_entropy,
    ) {
        let DnsCountSubject::App(app_key) = summary.subject else {
            continue;
        };
        if summary.distinct_name_count() >= random_threshold {
            push_dns_behavior_app_finding(
                "PB-Y04",
                Severity::Medium,
                app_key,
                summary.distinct_name_count(),
                dns_context,
                findings,
            );
        }
    }

    if sensitivity == AssistantSensitivity::High {
        let mut seen = BTreeSet::new();
        for event in &events {
            let Some(app_key) = event.app_key.as_deref() else {
                continue;
            };
            let Some(similar_to) = event.lookalike_catalog_domain.as_deref() else {
                continue;
            };
            let domain = event.name.trim().trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty()
                || !seen.insert((app_key.to_string(), domain.clone(), similar_to.to_string()))
            {
                continue;
            }
            let mut facts = FactMap::new();
            put_dns_app_facts(&mut facts, app_key, &catalog_apps);
            put_fact(&mut facts, "domain", FactValue::Text(domain.clone()));
            put_fact(
                &mut facts,
                "similar_to",
                FactValue::Text(similar_to.to_string()),
            );
            put_fact(
                &mut facts,
                "lookalike_min_label_chars",
                FactValue::Integer(DNS_LOOKALIKE_MIN_LABEL_CHARS as i64),
            );
            if let Some(finding) = make_finding(
                "PB-Y05",
                Severity::Low,
                SubjectKind::App,
                format!("{app_key}|{domain}"),
                facts,
                snapshot.collected_at,
            ) {
                findings.push(finding);
            }
        }
    }

    if singleton_text(snapshot, "adblock", "query_log_mode") != Some("Full") {
        return;
    }
    let minimum_total = scaled_usize_threshold(DNS_MOSTLY_BLOCKED_MIN_LOOKUPS, sensitivity);
    let minimum_percent = u32::try_from(scale_direct(DNS_MOSTLY_BLOCKED_MIN_PERCENT, sensitivity))
        .unwrap_or(u32::MAX);
    for ratio in
        blocked_lookup_ratios_by_app(observations.iter().copied(), now_ms, u64::MAX, &["blocked"])
    {
        if !blocked_ratio_reaches(ratio.blocked, ratio.total, minimum_total, minimum_percent) {
            continue;
        }
        let mut facts = FactMap::new();
        put_dns_app_facts(&mut facts, ratio.app_key, &catalog_apps);
        put_fact(
            &mut facts,
            "blocked",
            FactValue::Integer(ratio.blocked as i64),
        );
        put_fact(&mut facts, "total", FactValue::Integer(ratio.total as i64));
        put_fact(&mut facts, "query_log_mode", FactValue::Text("Full".into()));
        if let Some(finding) = make_finding(
            "PB-Y06",
            Severity::Medium,
            SubjectKind::App,
            ratio.app_key,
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
    use crate::assistant::facts::{
        FactCollectorInput, LiveConnectionReviewBatch, LiveConnectionReviewRow, collect_facts,
    };
    use crate::assistant::network_history::{
        NetworkHistoryActiveConnection, NetworkHistoryApp, NetworkHistoryCountry,
        NetworkHistoryDevice, NetworkHistoryDeviceTransition, NetworkHistoryPort,
        NetworkHistorySnapshot,
    };
    use crate::assistant::rolling_windows::{RollingAppDestinationSummary, RollingWindowsSnapshot};
    use crate::assistant::status_history::{
        StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
        status_history_snapshot_for_test,
    };
    use crate::network::{NetworkDevice, NetworkInventory};
    use crate::scorecard::{
        FactorHit, PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreHistoryPoint, ScoreResult,
        ScorecardFeedbackDecision, ScorecardFeedbackSource, ScorecardMark, ScorecardMarkScope,
        ScoredItem,
    };
    use snm_core::{
        AdblockListInfo, AdblockStatus, FirewallDaemonStatus, FirewallRule, ForwardedDeviceRule,
        PortRange, RuleAction, RuleDirection,
    };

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
            Some(FactValue::DurationMs(value)) => Some((*value).min(i64::MAX as u64) as i64),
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
            query_log_mode: "Full".into(),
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
            catalog_background_class: String::new(),
            catalog_domain_purpose_tags: Vec::new(),
            active_now: false,
            active_leaves_computer: false,
            active_outbound_initiation_observed: false,
            is_local: false,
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
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; PREFERENCE_FEATURE_COUNT],
            context_facts: crate::scorecard::ContextFacts::default(),
            history: Vec::new(),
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

    fn network_history_snapshot(
        app_first_seen_ms: i64,
        exe_mtime_ms: Option<i64>,
        ports: Vec<(u16, i64, u64)>,
        history_since_ms: i64,
    ) -> NetworkHistorySnapshot {
        let app_key = "risky.app".to_string();
        let mut snapshot = NetworkHistorySnapshot {
            history_since_ms: Some(history_since_ms),
            ..NetworkHistorySnapshot::default()
        };
        snapshot.apps.insert(
            app_key.clone(),
            NetworkHistoryApp {
                app_key: app_key.clone(),
                first_seen_ms: app_first_seen_ms,
                last_seen_ms: NOW,
                days_seen: 1,
                exe_mtime_ms,
            },
        );
        for (port, first_seen_ms, count) in ports {
            snapshot.ports.insert(
                (app_key.clone(), "tcp".to_string(), port),
                NetworkHistoryPort {
                    app_key: app_key.clone(),
                    proto: "tcp".into(),
                    port,
                    first_seen_ms,
                    last_seen_ms: NOW,
                    count,
                },
            );
        }
        snapshot
    }

    fn mark_network_port_reuse(
        history: &mut NetworkHistorySnapshot,
        port: u16,
        prior_last_seen_ms: i64,
        reuse_first_seen_ms: i64,
    ) {
        history.port_reuse_observations.insert(
            ("risky.app".to_string(), "tcp".to_string(), port),
            crate::assistant::network_history::NetworkHistoryPortReuse {
                prior_last_seen_ms,
                reused_first_seen_ms: reuse_first_seen_ms,
            },
        );
    }

    fn firewall_status_with_rules(rules: Vec<FirewallRule>) -> FirewallDaemonStatus {
        FirewallDaemonStatus {
            enabled: true,
            active: true,
            backend: "test".into(),
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            rules,
            ..FirewallDaemonStatus::default()
        }
    }

    fn active_scorecard_item(port: u16) -> ScoredItem {
        let mut item = scored_item(ScoreBand::Low, -1, Vec::new());
        item.active_now = true;
        item.active_leaves_computer = true;
        item.active_outbound_initiation_observed = true;
        item.ports = vec![port];
        item
    }

    fn evaluate_scorecard_history(
        item: &ScoredItem,
        history: &NetworkHistorySnapshot,
        firewall_status: Option<&FirewallDaemonStatus>,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let items = std::slice::from_ref(item);
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status,
                scorecard_items: Some(items),
                network_history: Some(history),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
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
                ..ThreatsDnsNetworkTlsContext::default()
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
        status.forwarding.policy = snm_core::ForwardingPolicy::Drop;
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
    fn batch2_scorecard_factor_cards_positive_negative_and_exact_facts() {
        let cases = [
            ("S01", "PB-T13", Severity::High),
            ("S02", "PB-T14", Severity::High),
            ("S03", "PB-T15", Severity::Medium),
            ("S04", "PB-T16", Severity::Medium),
            ("S05", "PB-T17", Severity::Medium),
            ("S06", "PB-T18", Severity::Low),
            ("S07", "PB-T19", Severity::Medium),
            ("S08", "PB-T20", Severity::High),
            ("S09", "PB-T21", Severity::Medium),
            ("S10", "PB-T22", Severity::High),
            ("S11", "PB-T23", Severity::Medium),
            ("S12", "PB-T24", Severity::High),
            ("R03", "PB-T25", Severity::Medium),
            ("U01", "PB-T26", Severity::Medium),
        ];
        for (factor_id, kind, severity) in cases {
            let item = scored_item(
                ScoreBand::HighAttention,
                -1,
                vec![factor_hit(factor_id, 20)],
            );
            let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
            let factor_finding = finding(&evaluation, kind)
                .unwrap_or_else(|| panic!("active factor {factor_id} must fire {kind}"));
            assert_eq!(factor_finding.severity, severity);
            assert_eq!(factor_finding.subject.id, "risky.app|bad.example");
            assert_eq!(
                fact_text(factor_finding, "item_key"),
                Some("risky.app|bad.example".into())
            );
            assert_eq!(fact_integer(factor_finding, "score"), Some(70));
            assert_eq!(fact_integer(factor_finding, "decision"), Some(-1));
            assert_eq!(
                fact_text(factor_finding, "exe"),
                Some("/opt/risky".to_string())
            );
            assert!(
                fact_text(factor_finding, "factor").is_some_and(|value| !value.is_empty()),
                "factor title fallback must always be non-empty"
            );

            let unrelated = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S99", 20)]);
            assert!(
                finding(&evaluate_scorecard(&[unrelated]), kind).is_none(),
                "{kind} must not fire without {factor_id}"
            );

            let looks_fine =
                scored_item(ScoreBand::HighAttention, 0, vec![factor_hit(factor_id, 20)]);
            assert!(
                finding(&evaluate_scorecard(&[looks_fine]), kind).is_none(),
                "an explicit looks-fine decision suppresses {kind}"
            );
        }
    }

    fn expected_catalog_item(host: &str, suffixes: &[&str]) -> ScoredItem {
        let mut item = scored_item(
            ScoreBand::HighAttention,
            -1,
            vec![
                factor_hit("S04", 20),
                factor_hit("S05", 20),
                factor_hit("S06", 20),
            ],
        );
        item.item_key = format!("risky.app|{host}");
        item.host_key = host.into();
        item.destination = host.into();
        item.catalog_entry_name = "risky-entry".into();
        item.catalog_expected_domain_suffixes = suffixes
            .iter()
            .map(|suffix| (*suffix).to_string())
            .collect();
        item
    }

    #[test]
    fn expected_domain_suffix_matching_is_exact_dot_bounded_and_case_normalized() {
        for (destination, suffix) in [
            ("example.com", "example.com"),
            ("cdn.example.com", "example.com"),
            ("deep.cdn.example.com", "example.com"),
            ("CDN.EXAMPLE.COM", "example.com"),
            ("cdn.example.com", "EXAMPLE.COM"),
            ("cdn.example.com.", "example.com"),
        ] {
            assert!(
                host_matches_exact_or_dot_boundary(destination, suffix),
                "{destination} must match expected suffix {suffix}"
            );
        }
        for (destination, suffix) in [
            ("badexample.com", "example.com"),
            ("example.com.evil", "example.com"),
            ("example.com", "cdn.example.com"),
            ("192.0.2.0/24", "example.com"),
            ("", "example.com"),
            ("example.com", ""),
        ] {
            assert!(
                !host_matches_exact_or_dot_boundary(destination, suffix),
                "{destination} must not match expected suffix {suffix}"
            );
        }

        let suffixes = vec!["example.com".to_string()];
        for kind in ["PB-T08", "PB-T16", "PB-T17", "PB-T18"] {
            assert!(
                expected_destination_suppression_matches(
                    kind,
                    "risky-entry",
                    "cdn.example.com",
                    &suffixes,
                ),
                "{kind} is in the owner-approved suppression set"
            );
        }
        assert!(
            !expected_destination_suppression_matches(
                "PB-T19",
                "risky-entry",
                "cdn.example.com",
                &suffixes,
            ),
            "the suppression set does not widen to other threat cards"
        );
    }

    #[test]
    fn expected_destination_suppresses_t16_t17_t18_for_exact_subdomain_and_case_variants() {
        for host in [
            "example.com",
            "cdn.example.com",
            "deep.cdn.example.com",
            "CDN.EXAMPLE.COM",
        ] {
            let item = expected_catalog_item(host, &["ExAmple.COM"]);
            let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
            for kind in ["PB-T16", "PB-T17", "PB-T18"] {
                assert!(
                    finding(&evaluation, kind).is_none(),
                    "{kind} must be suppressed for expected destination {host}"
                );
            }
        }
    }

    #[test]
    fn expected_destination_does_not_suppress_unknown_listless_or_nonmatching_apps() {
        let mut unknown = expected_catalog_item("cdn.example.com", &["example.com"]);
        unknown.catalog_entry_name.clear();
        let without_list = expected_catalog_item("cdn.example.com", &[]);
        let cases = [
            ("unknown catalog application", unknown),
            ("known application without an expected list", without_list),
            (
                "suffix text without a dot boundary",
                expected_catalog_item("badexample.com", &["example.com"]),
            ),
            (
                "expected suffix as a parent of a different domain",
                expected_catalog_item("example.com.evil", &["example.com"]),
            ),
            (
                "completely different destination",
                expected_catalog_item("unrelated.test", &["example.com"]),
            ),
        ];
        for (label, item) in cases {
            let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
            for kind in ["PB-T16", "PB-T17", "PB-T18"] {
                assert!(
                    finding(&evaluation, kind).is_some(),
                    "{kind} must still fire for {label}"
                );
            }
        }
    }

    #[test]
    fn scorecard_factor_findings_carry_suggestion_context_facts() {
        let mut item = scored_item(ScoreBand::HighAttention, 1, vec![factor_hit("S01", 20)]);
        item.catalog_category = "security".into();
        item.catalog_protected_path = true;
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        let finding = finding(&evaluation, "PB-T13").expect("active factor fires");
        assert_eq!(fact_integer(finding, "decision"), Some(1));
        assert_eq!(fact_text(finding, "exe"), Some("/opt/risky".to_string()));
        assert_eq!(
            fact_text(finding, "catalog_category"),
            Some("security".to_string())
        );
        assert_eq!(fact_bool(finding, "catalog_protected_path"), Some(true));
    }

    #[test]
    fn batch2_scorecard_incomplete_and_truncation_visibility() {
        let mut inactive_hit = factor_hit("S01", 0);
        inactive_hit.inactive = true;
        let mut item = scored_item(ScoreBand::Review, -1, Vec::new());
        item.result.not_checked = vec![inactive_hit];
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        let incomplete = finding(&evaluation, "PB-T27").expect("inactive checks fire");
        assert_eq!(fact_integer(incomplete, "unavailable_check_count"), Some(1));
        assert_eq!(fact_integer(incomplete, "decision"), Some(-1));
        assert_eq!(
            fact_text(incomplete, "item_key"),
            Some("risky.app|bad.example".into())
        );

        let complete = scored_item(ScoreBand::Review, -1, Vec::new());
        assert!(
            finding(&evaluate_scorecard(&[complete]), "PB-T27").is_none(),
            "no inactive factor rows means no incomplete-check finding"
        );

        let truncated_item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
        let truncated_items = vec![truncated_item; 1001];
        let truncated_evaluation = evaluate_scorecard(&truncated_items);
        let truncated = finding(&truncated_evaluation, "PB-T28")
            .expect("one row beyond the bounded inventory fires");
        assert_eq!(
            fact_integer(truncated, "omitted_scorecard_row_count"),
            Some(1)
        );
        assert_eq!(
            fact_text(truncated, "item_key"),
            Some("risky.app|bad.example".into()),
            "the approved card requires a deterministic scorecard detail key"
        );

        let untruncated = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
        assert!(
            finding(&evaluate_scorecard(&[untruncated]), "PB-T28").is_none(),
            "a complete scorecard inventory does not fire"
        );
    }

    fn visibility_firewall_status() -> FirewallDaemonStatus {
        FirewallDaemonStatus {
            enabled: true,
            active: true,
            backend: "linux-nftables".into(),
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            ..FirewallDaemonStatus::default()
        }
    }

    fn blocked_connection(id: &str) -> snm_core::FirewallBlockedConnection {
        snm_core::FirewallBlockedConnection {
            id: id.into(),
            time_unix_ms: NOW_U64 - 1_000,
            process_name: String::new(),
            pid: None,
            process_path: None,
            source: "prompt".into(),
            source_port: None,
            destination: "198.51.100.10".into(),
            destination_port: Some(443),
            protocol: "tcp".into(),
            direction: "outbound".into(),
            rule_id: None,
            reason: "blocked".into(),
            decision_source: "test".into(),
            decision_kind: "rule".into(),
            decision_subject: "test-rule".into(),
            decision_rule_action: "block".into(),
            decision_rule_group: String::new(),
            count: 1,
        }
    }

    fn evaluate_visibility_firewall(
        status: &FirewallDaemonStatus,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    #[test]
    fn batch2_blocked_history_capacity_and_process_visibility_are_platform_honest() {
        let mut full = visibility_firewall_status();
        full.blocked = (0..snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES)
            .map(|index| blocked_connection(&format!("blocked-{index}")))
            .collect();
        let full_evaluation = evaluate_visibility_firewall(&full);
        let capacity = finding(&full_evaluation, "PB-T29").expect("exact capacity fires");
        assert_eq!(
            fact_integer(capacity, "retained_blocked_row_count"),
            Some(snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES as i64)
        );

        let mut below = visibility_firewall_status();
        below.blocked = (0..snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES - 1)
            .map(|index| blocked_connection(&format!("blocked-{index}")))
            .collect();
        assert!(
            finding(&evaluate_visibility_firewall(&below), "PB-T29").is_none(),
            "one row below capacity does not fire"
        );

        let mut unattributed = visibility_firewall_status();
        unattributed.blocked = vec![blocked_connection("blocked-no-process")];
        let unattributed_evaluation = evaluate_visibility_firewall(&unattributed);
        let no_process = finding(&unattributed_evaluation, "PB-T30")
            .expect("Linux outbound row without process identity fires");
        assert_eq!(
            fact_text(no_process, "destination"),
            Some("198.51.100.10".into())
        );

        let mut attributed_row = blocked_connection("blocked-with-process");
        attributed_row.pid = Some(123);
        attributed_row.process_name = "example-app".into();
        let mut attributed = visibility_firewall_status();
        attributed.blocked = vec![attributed_row];
        assert!(
            finding(&evaluate_visibility_firewall(&attributed), "PB-T30").is_none(),
            "pid plus process display is process identity"
        );

        let mut inbound_row = blocked_connection("blocked-inbound");
        inbound_row.direction = "inbound".into();
        let mut inbound = visibility_firewall_status();
        inbound.blocked = vec![inbound_row];
        assert!(
            finding(&evaluate_visibility_firewall(&inbound), "PB-T30").is_none(),
            "the approved card explicitly excludes inbound traffic"
        );

        let mut other_platform = visibility_firewall_status();
        other_platform.backend = "windows-wfp".into();
        other_platform.blocked = vec![blocked_connection("blocked-no-process")];
        assert!(
            finding(&evaluate_visibility_firewall(&other_platform), "PB-T30").is_none(),
            "platforms without implemented attribution are honestly excluded"
        );
    }

    #[test]
    fn batch2_threat_hit_truncation_and_positive_hit_facts() {
        let hit = |index: usize, count: u64| snm_core::ThreatIndicatorHit {
            kind: "ip".into(),
            value: format!("198.51.100.{index}"),
            count,
            last_unix_ms: NOW_U64 - 1_000,
        };

        let mut truncated = visibility_firewall_status();
        truncated.threat_indicator_hits = (0..=1024).map(|index| hit(index, 0)).collect();
        let truncated_evaluation = evaluate_visibility_firewall(&truncated);
        let omitted = finding(&truncated_evaluation, "PB-T31")
            .expect("one hit row beyond the collection bound fires");
        assert_eq!(
            fact_integer(omitted, "omitted_threat_hit_row_count"),
            Some(1)
        );

        let mut untruncated = visibility_firewall_status();
        untruncated.threat_indicator_hits = (0..1024).map(|index| hit(index, 0)).collect();
        assert!(
            finding(&evaluate_visibility_firewall(&untruncated), "PB-T31").is_none(),
            "exactly fitting the collection bound is not truncation"
        );

        let mut positive = visibility_firewall_status();
        positive.threat_indicator_hits = vec![hit(1, 3)];
        let positive_evaluation = evaluate_visibility_firewall(&positive);
        let threat_hit = finding(&positive_evaluation, "PB-T32").expect("positive hit delta fires");
        assert_eq!(fact_text(threat_hit, "threat_kind"), Some("ip".into()));
        assert_eq!(fact_text(threat_hit, "value"), Some("198.51.100.1".into()));
        assert_eq!(fact_integer(threat_hit, "hit_count"), Some(3));
        assert_eq!(
            fact_integer(threat_hit, "last"),
            Some(NOW - 1_000),
            "the exact last-hit timestamp is typed evidence"
        );

        let mut zero = visibility_firewall_status();
        zero.threat_indicator_hits = vec![hit(1, 0)];
        assert!(
            finding(&evaluate_visibility_firewall(&zero), "PB-T32").is_none(),
            "a zero delta does not fire"
        );
    }

    fn batch2_dns_base() -> AdblockStatus {
        adblock_status(
            vec![adblock_list(100, "Ads", true, NOW_U64, 0)],
            "example.com\n",
        )
    }

    #[test]
    fn batch2_dns_resolver_state_positive_and_negative_cases() {
        let mut resolver_down = batch2_dns_base();
        resolver_down.resolver_running = false;
        assert!(
            finding(&evaluate_adblock(&resolver_down), "PB-D09").is_some(),
            "enabled filtering with a stopped resolver fires"
        );
        let mut disabled = resolver_down.clone();
        disabled.enabled = false;
        assert!(
            finding(&evaluate_adblock(&disabled), "PB-D09").is_none(),
            "disabled filtering implements the negative case"
        );
        assert!(
            finding(&evaluate_adblock(&batch2_dns_base()), "PB-D09").is_none(),
            "a running resolver does not fire"
        );

        let mut error = batch2_dns_base();
        error.last_error = Some("resolver bind failed".into());
        let error_evaluation = evaluate_adblock(&error);
        let error_finding = finding(&error_evaluation, "PB-D10").expect("DNS error fires");
        assert_eq!(
            fact_text(error_finding, "error"),
            Some("resolver bind failed".into())
        );
        assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D10").is_none());

        let mut encrypted_inactive = batch2_dns_base();
        encrypted_inactive.encrypted_dns.enabled = true;
        encrypted_inactive.encrypted_dns_status.active = false;
        assert!(
            finding(&evaluate_adblock(&encrypted_inactive), "PB-D11").is_some(),
            "enabled but inactive encrypted DNS fires"
        );
        let mut encrypted_active = encrypted_inactive.clone();
        encrypted_active.encrypted_dns_status.active = true;
        assert!(
            finding(&evaluate_adblock(&encrypted_active), "PB-D11").is_none(),
            "active encrypted DNS does not fire"
        );
        assert!(
            finding(&evaluate_adblock(&batch2_dns_base()), "PB-D11").is_none(),
            "disabled encrypted DNS does not fire"
        );

        let mut encrypted_error = batch2_dns_base();
        encrypted_error.encrypted_dns_status.last_error = "upstream handshake failed".into();
        let encrypted_error_evaluation = evaluate_adblock(&encrypted_error);
        let encrypted_error_finding =
            finding(&encrypted_error_evaluation, "PB-D12").expect("encrypted-DNS error fires");
        assert_eq!(
            fact_text(encrypted_error_finding, "error"),
            Some("upstream handshake failed".into())
        );
        assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D12").is_none());

        let mut failures = batch2_dns_base();
        failures.encrypted_dns_status.encrypted_failures_total = 2;
        let failure_evaluation = evaluate_adblock(&failures);
        let failure_finding =
            finding(&failure_evaluation, "PB-D13").expect("failure counter fires");
        assert_eq!(
            fact_integer(failure_finding, "encrypted_dns_failure_count"),
            Some(2)
        );
        assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D13").is_none());

        let mut upstream_errors = batch2_dns_base();
        upstream_errors.stats.upstream_errors_total = 3;
        let upstream_evaluation = evaluate_adblock(&upstream_errors);
        let upstream_finding =
            finding(&upstream_evaluation, "PB-D14").expect("upstream error counter fires");
        assert_eq!(
            fact_integer(upstream_finding, "upstream_error_count"),
            Some(3)
        );
        assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D14").is_none());

        let mut no_upstreams = batch2_dns_base();
        no_upstreams.upstreams.clear();
        assert!(
            finding(&evaluate_adblock(&no_upstreams), "PB-D15").is_some(),
            "an empty upstream list fires while encrypted DNS is inactive"
        );
        let mut encrypted_active = no_upstreams.clone();
        encrypted_active.encrypted_dns_status.active = true;
        assert!(
            finding(&evaluate_adblock(&encrypted_active), "PB-D15").is_none(),
            "active encrypted DNS implements the card not_when clause"
        );
        assert!(
            finding(&evaluate_adblock(&batch2_dns_base()), "PB-D15").is_none(),
            "one configured upstream is the negative case"
        );

        let mut reduced_logging = batch2_dns_base();
        reduced_logging.query_log_mode = "BlockedOnly".into();
        let logging_evaluation = evaluate_adblock(&reduced_logging);
        let logging = finding(&logging_evaluation, "PB-D16").expect("non-Full query logging fires");
        assert_eq!(fact_text(logging, "mode"), Some("BlockedOnly".into()));
        assert!(
            finding(&evaluate_adblock(&batch2_dns_base()), "PB-D16").is_none(),
            "the exact runtime spelling Full is the negative case"
        );

        let mut paused = batch2_dns_base();
        paused.paused_until_unix_ms = NOW_U64 + 60_000;
        let paused_evaluation = evaluate_adblock(&paused);
        let paused_finding = finding(&paused_evaluation, "PB-D18").expect("future pause fires");
        assert!(fact_text(paused_finding, "until").is_some());
        let mut expired = batch2_dns_base();
        expired.paused_until_unix_ms = NOW_U64 - 1;
        assert!(finding(&evaluate_adblock(&expired), "PB-D18").is_none());
    }

    fn adblock_query(
        name: &str,
        result: &str,
        time_unix_ms: u64,
        process_name: Option<&str>,
    ) -> snm_core::AdblockQueryLogEntry {
        snm_core::AdblockQueryLogEntry {
            time_unix_ms,
            name: name.into(),
            query_type: "A".into(),
            result: result.into(),
            matched_pattern: (result == "blocked").then(|| "blocked.example".into()),
            list_id: (result == "blocked").then_some(1),
            client_addr: Some("127.0.0.1".into()),
            client_pid: process_name.map(|_| 1234),
            client_process_name: process_name.map(str::to_string),
            client_exe: process_name.map(|name| format!("/usr/bin/{name}")),
        }
    }

    fn dns_behavior_query(
        name: &str,
        query_type: &str,
        result: &str,
        age_ms: u64,
        process_name: Option<&str>,
    ) -> snm_core::AdblockQueryLogEntry {
        let mut row = adblock_query(name, result, NOW_U64 - age_ms, process_name);
        row.query_type = query_type.into();
        row
    }

    fn dns_catalog_metadata(
        apps: &[(&str, &str, &[&str])],
        lookalike_domains: &[&str],
    ) -> crate::assistant::facts::CatalogDnsMetadataBatch {
        let apps = apps
            .iter()
            .map(|(app_key, category, expected)| {
                (
                    (*app_key).to_string(),
                    crate::assistant::facts::CatalogDnsAppMetadata {
                        app_key: (*app_key).to_string(),
                        process_name: (*app_key).to_string(),
                        exe: format!("/usr/bin/{app_key}"),
                        display_name: (*app_key).to_string(),
                        catalog_matched: !category.is_empty() || !expected.is_empty(),
                        catalog_entry_name: if !category.is_empty() || !expected.is_empty() {
                            format!("{app_key}-entry")
                        } else {
                            String::new()
                        },
                        catalog_category: (*category).to_string(),
                        catalog_background_class: String::new(),
                        expected_domain_suffixes: expected
                            .iter()
                            .map(|domain| (*domain).to_string())
                            .collect(),
                        expected_domain_suffixes_truncated: false,
                    },
                )
            })
            .collect();
        crate::assistant::facts::CatalogDnsMetadataBatch {
            apps,
            omitted_app_count: 0,
            lookalike_services: std::sync::Arc::new(
                crate::assistant::dns_detectors::DnsLookAlikeServiceIndex::new(
                    lookalike_domains
                        .iter()
                        .map(|domain| (*domain).to_string())
                        .collect::<Vec<_>>(),
                ),
            ),
        }
    }

    fn default_dns_catalog_metadata() -> crate::assistant::facts::CatalogDnsMetadataBatch {
        dns_catalog_metadata(&[("sample", "", &[])], &["microsoft.com"])
    }

    fn evaluate_adblock_dns(
        status: &AdblockStatus,
        metadata: Option<&crate::assistant::facts::CatalogDnsMetadataBatch>,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                adblock_status: Some(status),
                catalog_dns_metadata: metadata,
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    fn distinct_count(evaluation: &ThreatsDnsNetworkTlsEvaluation, kind: &str) -> usize {
        evaluation
            .findings
            .iter()
            .filter(|finding| finding.kind.as_str() == kind)
            .count()
    }

    #[test]
    fn dt26b_y01_long_names_fire_boundary_exclusions_and_missing_attribution() {
        let metadata = default_dns_catalog_metadata();
        let mut status = batch2_dns_base();
        status.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    &format!("{}{}.example", "a".repeat(58), index),
                    "A",
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
        let long_name_finding =
            finding(&evaluation, "PB-Y01").expect("20 distinct long names fire");
        assert_eq!(long_name_finding.severity, Severity::Medium);
        assert_eq!(fact_text(long_name_finding, "app"), Some("sample".into()));
        assert_eq!(fact_integer(long_name_finding, "count"), Some(20));
        assert_eq!(fact_integer(long_name_finding, "minutes"), Some(10));

        assert!(
            finding(
                &evaluate_adblock_dns(&status, None, AssistantSensitivity::Normal),
                "PB-Y01"
            )
            .is_none(),
            "unknown catalog exclusion facts suppress rather than guessing"
        );

        status.recent_queries.pop();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y01"
            )
            .is_none(),
            "19 distinct names are below the Normal boundary"
        );

        let mut outside = batch2_dns_base();
        outside.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    &format!("{}{}.example", "a".repeat(58), index),
                    "A",
                    "forwarded",
                    10 * 60 * 1000 + 1,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&outside, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y01"
            )
            .is_none(),
            "rows outside the fixed ten-minute window do not count"
        );

        let mut unattributed = batch2_dns_base();
        unattributed.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    &format!("{}{}.example", "a".repeat(58), index),
                    "A",
                    "forwarded",
                    1_000,
                    None,
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&unattributed, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y01"
            )
            .is_none(),
            "per-app cards never fire without process attribution"
        );
    }

    #[test]
    fn dt26b_y01_expected_domain_and_sensitivity_scaling() {
        let mut status = batch2_dns_base();
        status.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    &format!("{}{}.expected.example", "a".repeat(52), index),
                    "A",
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        let excluded = dns_catalog_metadata(&[("sample", "", &["expected.example"])], &[]);
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&excluded), AssistantSensitivity::Normal),
                "PB-Y01"
            )
            .is_none(),
            "catalog expected domains implement the card exclusion"
        );

        let metadata = default_dns_catalog_metadata();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Low),
                "PB-Y01"
            )
            .is_none(),
            "Low sensitivity doubles the count threshold"
        );
        status.recent_queries.truncate(10);
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High),
                "PB-Y01"
            )
            .is_some(),
            "High sensitivity halves the count threshold"
        );
    }

    #[test]
    fn dt26b_y02_unusual_types_count_lookups_and_mail_txt_exclusion() {
        let metadata = default_dns_catalog_metadata();
        let mut status = batch2_dns_base();
        status.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    "same.example",
                    ["TXT", "NULL", "ANY"][index % 3],
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
        let unusual_type_finding = finding(&evaluation, "PB-Y02").expect("20 unusual lookups fire");
        assert_eq!(fact_integer(unusual_type_finding, "count"), Some(20));
        status.recent_queries.pop();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y02"
            )
            .is_none(),
            "19 unusual lookups do not fire"
        );

        let mut txt_only = batch2_dns_base();
        txt_only.recent_queries = (0..20)
            .map(|_| dns_behavior_query("same.example", "TXT", "forwarded", 1_000, Some("sample")))
            .collect();
        let mail = dns_catalog_metadata(&[("sample", "email", &[])], &[]);
        assert!(
            finding(
                &evaluate_adblock_dns(&txt_only, Some(&mail), AssistantSensitivity::Normal),
                "PB-Y02"
            )
            .is_none(),
            "mail applications are excluded for TXT only"
        );
        txt_only.recent_queries[0].query_type = "NULL".into();
        assert!(
            finding(
                &evaluate_adblock_dns(&txt_only, Some(&mail), AssistantSensitivity::Normal),
                "PB-Y02"
            )
            .is_none(),
            "the remaining 19 TXT rows are still excluded for a mail app"
        );

        let mut null_only = batch2_dns_base();
        null_only.recent_queries = (0..20)
            .map(|_| dns_behavior_query("same.example", "NULL", "forwarded", 1_000, Some("sample")))
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&null_only, Some(&mail), AssistantSensitivity::Normal),
                "PB-Y02"
            )
            .is_some(),
            "the mail exclusion is limited to TXT rows"
        );

        let mut sensitivity_rows = batch2_dns_base();
        sensitivity_rows.recent_queries = (0..20)
            .map(|index| {
                dns_behavior_query(
                    "same.example",
                    ["TXT", "NULL", "ANY"][index % 3],
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(
                    &sensitivity_rows,
                    Some(&metadata),
                    AssistantSensitivity::Low
                ),
                "PB-Y02"
            )
            .is_none(),
            "Low sensitivity doubles the unusual-query count threshold"
        );
        sensitivity_rows.recent_queries.truncate(10);
        assert!(
            finding(
                &evaluate_adblock_dns(
                    &sensitivity_rows,
                    Some(&metadata),
                    AssistantSensitivity::High
                ),
                "PB-Y02"
            )
            .is_some(),
            "High sensitivity halves the unusual-query count threshold"
        );
    }

    #[test]
    fn dt26b_y03_nxdomain_app_or_computer_scope_and_boundaries() {
        let mut metadata = default_dns_catalog_metadata();
        metadata
            .apps
            .get_mut("sample")
            .expect("sample metadata")
            .display_name = "Sample App".into();
        let mut status = batch2_dns_base();
        status.recent_queries = (0..30)
            .map(|index| {
                dns_behavior_query(
                    &format!("missing-{index}.example"),
                    "A",
                    "NXDOMAIN",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
        let failing_name_finding =
            finding(&evaluation, "PB-Y03").expect("30 distinct NXDOMAIN names fire");
        assert_eq!(failing_name_finding.severity, Severity::Low);
        assert_eq!(
            fact_text(failing_name_finding, "scope"),
            Some("Sample App".into())
        );
        assert_eq!(fact_integer(failing_name_finding, "count"), Some(30));
        assert_eq!(
            distinct_count(&evaluation, "PB-Y03"),
            1,
            "fully attributed evidence emits one app-scoped row"
        );

        status.recent_queries.pop();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y03"
            )
            .is_none(),
            "29 distinct failing names do not fire"
        );

        let mut computer = batch2_dns_base();
        computer.recent_queries = (0..30)
            .map(|index| {
                dns_behavior_query(
                    &format!("missing-{index}.example"),
                    "A",
                    "nxdomain",
                    1_000,
                    None,
                )
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&computer, Some(&metadata), AssistantSensitivity::Normal);
        let computer_finding =
            finding(&evaluation, "PB-Y03").expect("unattributed rows may use computer scope");
        assert_eq!(
            fact_text(computer_finding, "scope"),
            Some("this computer".into())
        );
        assert!(
            finding(
                &evaluate_adblock_dns(&computer, None, AssistantSensitivity::Normal),
                "PB-Y03"
            )
            .is_some(),
            "computer-scope failing lookups do not depend on catalog exclusions"
        );

        let mut forwarded = batch2_dns_base();
        forwarded.recent_queries = (0..30)
            .map(|index| {
                dns_behavior_query(
                    &format!("missing-{index}.example"),
                    "A",
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&forwarded, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y03"
            )
            .is_none(),
            "the verified production blocked/forwarded result strings never satisfy NXDOMAIN"
        );

        let mut sensitivity_rows = batch2_dns_base();
        sensitivity_rows.recent_queries = (0..30)
            .map(|index| {
                dns_behavior_query(
                    &format!("missing-{index}.example"),
                    "A",
                    "NXDOMAIN",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(
                    &sensitivity_rows,
                    Some(&metadata),
                    AssistantSensitivity::Low
                ),
                "PB-Y03"
            )
            .is_none(),
            "Low sensitivity doubles the failing-name count threshold"
        );
        sensitivity_rows.recent_queries.truncate(15);
        assert!(
            finding(
                &evaluate_adblock_dns(
                    &sensitivity_rows,
                    Some(&metadata),
                    AssistantSensitivity::High
                ),
                "PB-Y03"
            )
            .is_some(),
            "High sensitivity halves the failing-name count threshold"
        );
    }

    #[test]
    fn dt26b_y04_random_names_entropy_window_exclusions_and_sensitivity() {
        let metadata = default_dns_catalog_metadata();
        let alphabet = "abcdefghijklmn".chars().collect::<Vec<_>>();
        let random_name = |shift: usize| {
            alphabet
                .iter()
                .cycle()
                .skip(shift)
                .take(14)
                .collect::<String>()
                + ".test"
        };
        let mut status = batch2_dns_base();
        status.recent_queries = (0..10)
            .map(|index| {
                dns_behavior_query(&random_name(index), "A", "forwarded", 1_000, Some("sample"))
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
        let random_name_finding =
            finding(&evaluation, "PB-Y04").expect("10 random-looking distinct names fire");
        assert_eq!(fact_integer(random_name_finding, "count"), Some(10));
        assert_eq!(fact_integer(random_name_finding, "minutes"), Some(10));
        status.recent_queries.pop();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y04"
            )
            .is_none(),
            "9 distinct random-looking names do not fire"
        );

        let excluded = dns_catalog_metadata(&[("sample", "", &["test"])], &[]);
        let mut status = batch2_dns_base();
        status.recent_queries = (0..10)
            .map(|index| {
                dns_behavior_query(&random_name(index), "A", "forwarded", 1_000, Some("sample"))
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&excluded), AssistantSensitivity::Normal),
                "PB-Y04"
            )
            .is_none(),
            "catalog expected domains suppress random-name counting"
        );

        let mut content_network = batch2_dns_base();
        content_network.recent_queries = (0..10)
            .map(|index| {
                dns_behavior_query(
                    &(random_name(index).replace(".test", ".fastly.net")),
                    "A",
                    "forwarded",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(
                    &content_network,
                    Some(&metadata),
                    AssistantSensitivity::Normal
                ),
                "PB-Y04"
            )
            .is_none(),
            "the fixed built-in content-network suffix list suppresses random-name counting"
        );
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Low),
                "PB-Y04"
            )
            .is_none(),
            "Low sensitivity doubles the distinct-name threshold"
        );
        status.recent_queries.truncate(5);
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High),
                "PB-Y04"
            )
            .is_some(),
            "High sensitivity halves the distinct-name threshold"
        );
    }

    #[test]
    fn dt26b_y05_lookalike_is_high_only_exact_match_safe_and_attributed() {
        let metadata = default_dns_catalog_metadata();
        let mut status = batch2_dns_base();
        status.recent_queries = vec![dns_behavior_query(
            "microsft.com",
            "A",
            "forwarded",
            1_000,
            Some("sample"),
        )];
        let high = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High);
        let lookalike_finding =
            finding(&high, "PB-Y05").expect("edit-distance-one catalog domain fires at High");
        assert_eq!(lookalike_finding.severity, Severity::Low);
        assert_eq!(fact_text(lookalike_finding, "app"), Some("sample".into()));
        assert_eq!(
            fact_text(lookalike_finding, "domain"),
            Some("microsft.com".into())
        );
        assert_eq!(
            fact_text(lookalike_finding, "similar_to"),
            Some("microsoft.com".into())
        );
        for sensitivity in [AssistantSensitivity::Normal, AssistantSensitivity::Low] {
            assert!(
                finding(
                    &evaluate_adblock_dns(&status, Some(&metadata), sensitivity),
                    "PB-Y05"
                )
                .is_none(),
                "Y05 never fires outside High sensitivity"
            );
        }

        for safe_name in ["microsoft.com", "login.microsoft.com"] {
            let mut safe = batch2_dns_base();
            safe.recent_queries = vec![dns_behavior_query(
                safe_name,
                "A",
                "forwarded",
                1_000,
                Some("sample"),
            )];
            assert!(
                finding(
                    &evaluate_adblock_dns(&safe, Some(&metadata), AssistantSensitivity::High),
                    "PB-Y05"
                )
                .is_none(),
                "{safe_name} is exact or a subdomain and cannot fire"
            );
        }
        let mut unattributed = batch2_dns_base();
        unattributed.recent_queries = vec![dns_behavior_query(
            "microsft.com",
            "A",
            "forwarded",
            1_000,
            None,
        )];
        assert!(
            finding(
                &evaluate_adblock_dns(&unattributed, Some(&metadata), AssistantSensitivity::High),
                "PB-Y05"
            )
            .is_none(),
            "the program variable cannot be filled without attribution"
        );
    }

    #[test]
    fn dt26b_y06_mostly_blocked_requires_full_log_and_exact_ratio() {
        let metadata = default_dns_catalog_metadata();
        let mut status = batch2_dns_base();
        status.recent_queries = (0..50)
            .map(|index| {
                dns_behavior_query(
                    &format!("name-{index}.example"),
                    "A",
                    if index < 40 { "blocked" } else { "forwarded" },
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        let evaluation =
            evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
        let mostly_blocked_finding =
            finding(&evaluation, "PB-Y06").expect("exactly 40 of 50 blocked fires");
        assert_eq!(fact_integer(mostly_blocked_finding, "blocked"), Some(40));
        assert_eq!(fact_integer(mostly_blocked_finding, "total"), Some(50));
        assert!(
            finding(
                &evaluate_adblock_dns(&status, None, AssistantSensitivity::Normal),
                "PB-Y06"
            )
            .is_some(),
            "mostly-blocked evidence has no catalog exclusion dependency"
        );

        status.recent_queries[40].result = "blocked".into();
        status.recent_queries[41].result = "blocked".into();
        status.recent_queries.pop();
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y06"
            )
            .is_none(),
            "fewer than 50 total lookups do not fire"
        );

        let mut ratio_below = batch2_dns_base();
        ratio_below.recent_queries = (0..50)
            .map(|index| {
                dns_behavior_query(
                    &format!("name-{index}.example"),
                    "A",
                    if index < 39 { "blocked" } else { "forwarded" },
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&ratio_below, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y06"
            )
            .is_none(),
            "39 of 50 is below the exact 80 percent boundary"
        );

        let mut blocked_only = batch2_dns_base();
        blocked_only.query_log_mode = "BlockedOnly".into();
        blocked_only.recent_queries = (0..50)
            .map(|index| {
                dns_behavior_query(
                    &format!("name-{index}.example"),
                    "A",
                    "blocked",
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&blocked_only, Some(&metadata), AssistantSensitivity::Normal),
                "PB-Y06"
            )
            .is_none(),
            "BlockedOnly logging cannot prove the denominator"
        );

        let mut high_fixture = batch2_dns_base();
        high_fixture.recent_queries = (0..25)
            .map(|index| {
                dns_behavior_query(
                    &format!("name-{index}.example"),
                    "A",
                    if index < 10 { "blocked" } else { "forwarded" },
                    1_000,
                    Some("sample"),
                )
            })
            .collect();
        assert!(
            finding(
                &evaluate_adblock_dns(&high_fixture, Some(&metadata), AssistantSensitivity::High),
                "PB-Y06"
            )
            .is_some(),
            "High sensitivity halves the lookup-count and share thresholds"
        );
        assert!(
            finding(
                &evaluate_adblock_dns(&high_fixture, Some(&metadata), AssistantSensitivity::Low),
                "PB-Y06"
            )
            .is_none(),
            "Low sensitivity doubles those thresholds"
        );
    }

    #[test]
    fn batch2_dns_query_log_capacity_uses_raw_retained_rows() {
        let mut full = batch2_dns_base();
        full.recent_queries = (0..snm_core::MAX_DNS_QUERY_LOG_ENTRIES)
            .map(|_| adblock_query("same.example", "allowed", NOW_U64 - 1_000, None))
            .collect();
        let evaluation = evaluate_adblock(&full);
        let capacity = finding(&evaluation, "PB-D17")
            .expect("500 raw rows fire even when they aggregate to one row");
        assert_eq!(
            fact_integer(capacity, "retained_query_row_count"),
            Some(snm_core::MAX_DNS_QUERY_LOG_ENTRIES as i64)
        );

        let mut below = batch2_dns_base();
        below.recent_queries = (0..snm_core::MAX_DNS_QUERY_LOG_ENTRIES - 1)
            .map(|_| adblock_query("same.example", "allowed", NOW_U64 - 1_000, None))
            .collect();
        assert!(
            finding(&evaluate_adblock(&below), "PB-D17").is_none(),
            "499 raw rows do not fire"
        );
    }

    #[test]
    fn batch2_dns_list_state_quality_and_truncation_cases() {
        let empty_lists = adblock_status(Vec::new(), "");
        assert!(
            finding(&evaluate_adblock(&empty_lists), "PB-D19").is_some(),
            "enabled filtering without an enabled list fires"
        );
        let mut filtering_disabled = empty_lists.clone();
        filtering_disabled.enabled = false;
        assert!(
            finding(&evaluate_adblock(&filtering_disabled), "PB-D19").is_none(),
            "disabled filtering is the explicit negative case"
        );
        assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D19").is_none());
        let many_disabled_lists = (0..257)
            .map(|index| adblock_list(400 + index, "Ads", false, NOW_U64, 0))
            .collect::<Vec<_>>();
        assert!(
            finding(
                &evaluate_adblock(&adblock_status(many_disabled_lists, "")),
                "PB-D19"
            )
            .is_none(),
            "truncated list inventory cannot prove that no enabled list exists"
        );

        let mut empty_rule_list = adblock_list(101, "Ads", true, NOW_U64, 0);
        empty_rule_list.domain_rules = 0;
        empty_rule_list.network_rules = 0;
        let empty_rule_status = adblock_status(vec![empty_rule_list], "");
        let empty_rule_evaluation = evaluate_adblock(&empty_rule_status);
        let no_rules =
            finding(&empty_rule_evaluation, "PB-D20").expect("enabled zero-rule list fires");
        assert_eq!(fact_text(no_rules, "list_name"), Some("List 101".into()));

        let mut network_rule_list = adblock_list(102, "Ads", true, NOW_U64, 0);
        network_rule_list.domain_rules = 0;
        network_rule_list.network_rules = 1;
        assert!(
            finding(
                &evaluate_adblock(&adblock_status(vec![network_rule_list], "")),
                "PB-D20"
            )
            .is_none(),
            "any positive rule count is negative evidence"
        );
        let mut disabled_empty = adblock_list(103, "Ads", false, NOW_U64, 0);
        disabled_empty.domain_rules = 0;
        disabled_empty.network_rules = 0;
        assert!(
            finding(
                &evaluate_adblock(&adblock_status(vec![disabled_empty], "")),
                "PB-D20"
            )
            .is_none(),
            "disabled zero-rule lists do not fire"
        );

        let many_lists = (0..257)
            .map(|index| adblock_list(200 + index, "Ads", true, NOW_U64, 0))
            .collect::<Vec<_>>();
        let truncated_lists = adblock_status(many_lists, "");
        let truncated_lists_evaluation = evaluate_adblock(&truncated_lists);
        let omitted_lists = finding(&truncated_lists_evaluation, "PB-D21")
            .expect("one list beyond the collector bound fires");
        assert_eq!(
            fact_integer(omitted_lists, "omitted_list_row_count"),
            Some(1)
        );
        let exact_lists = (0..256)
            .map(|index| adblock_list(200 + index, "Ads", true, NOW_U64, 0))
            .collect::<Vec<_>>();
        assert!(
            finding(
                &evaluate_adblock(&adblock_status(exact_lists, "")),
                "PB-D21"
            )
            .is_none(),
            "exactly fitting the collection bound is not truncation"
        );

        let long_allow = (0..1025)
            .map(|index| format!("allow{index}.example"))
            .collect::<Vec<_>>()
            .join("\n");
        let truncated_allow = adblock_status(
            vec![adblock_list(300, "Ads", true, NOW_U64, 0)],
            &long_allow,
        );
        let truncated_allow_evaluation = evaluate_adblock(&truncated_allow);
        let omitted_allow = finding(&truncated_allow_evaluation, "PB-D22")
            .expect("one personal allow row beyond the collector bound fires");
        assert_eq!(
            fact_text(omitted_allow, "list_name"),
            Some("allow list".into())
        );
        assert_eq!(
            fact_integer(omitted_allow, "omitted_personal_entry_count"),
            Some(1)
        );

        let mut truncated_block = batch2_dns_base();
        truncated_block.personal_block_content = (0..1025)
            .map(|index| format!("block{index}.example"))
            .collect::<Vec<_>>()
            .join("\n");
        let truncated_block_evaluation = evaluate_adblock(&truncated_block);
        let omitted_block = finding(&truncated_block_evaluation, "PB-D22")
            .expect("block-list truncation also fires");
        assert_eq!(
            fact_text(omitted_block, "list_name"),
            Some("block list".into())
        );
        assert!(
            finding(&evaluate_adblock(&batch2_dns_base()), "PB-D22").is_none(),
            "short personal lists are complete"
        );
    }

    #[test]
    fn batch2_dns_bounded_query_evidence_thresholds_and_attribution() {
        let mut heavily_blocked = batch2_dns_base();
        heavily_blocked.recent_queries = (0..200)
            .map(|_| adblock_query("heavy.example", "blocked", NOW_U64 - 2_000, Some("app")))
            .collect();
        let heavy_evaluation = evaluate_adblock(&heavily_blocked);
        let heavy = finding(&heavy_evaluation, "PB-D23").expect("200 retained blocks fire");
        assert_eq!(fact_integer(heavy, "blocked_count_24h"), Some(200));
        assert_eq!(fact_integer(heavy, "hours"), Some(24));

        let mut below_heavy = batch2_dns_base();
        below_heavy.recent_queries = (0..199)
            .map(|_| adblock_query("heavy.example", "blocked", NOW_U64 - 2_000, Some("app")))
            .collect();
        assert!(finding(&evaluate_adblock(&below_heavy), "PB-D23").is_none());

        let mut conflict = batch2_dns_base();
        conflict.recent_queries = vec![
            adblock_query("conflict.example", "blocked", NOW_U64 - 2_000, Some("app")),
            adblock_query("conflict.example", "allowed", NOW_U64 - 1_000, Some("app")),
        ];
        assert!(
            finding(&evaluate_adblock(&conflict), "PB-D24").is_some(),
            "blocked and non-blocked rows for one normalized domain conflict"
        );
        let mut one_outcome = batch2_dns_base();
        one_outcome.recent_queries = vec![adblock_query(
            "conflict.example",
            "blocked",
            NOW_U64 - 2_000,
            Some("app"),
        )];
        assert!(finding(&evaluate_adblock(&one_outcome), "PB-D24").is_none());

        let mut unattributed = batch2_dns_base();
        unattributed.recent_queries = vec![adblock_query(
            "unattributed.example",
            "blocked",
            NOW_U64 - 1_000,
            None,
        )];
        assert!(
            finding(&evaluate_adblock(&unattributed), "PB-D25").is_some(),
            "a blocked row without process names fires"
        );
        let mut attributed = batch2_dns_base();
        attributed.recent_queries = vec![adblock_query(
            "attributed.example",
            "blocked",
            NOW_U64 - 1_000,
            Some("one-app"),
        )];
        let attributed_evaluation = evaluate_adblock(&attributed);
        assert!(finding(&attributed_evaluation, "PB-D25").is_none());
        assert!(finding(&attributed_evaluation, "PB-D26").is_none());

        let mut ambiguous = batch2_dns_base();
        ambiguous.recent_queries = vec![
            adblock_query(
                "ambiguous.example",
                "blocked",
                NOW_U64 - 1_000,
                Some("one-app"),
            ),
            adblock_query(
                "ambiguous.example",
                "blocked",
                NOW_U64 - 900,
                Some("two-app"),
            ),
        ];
        let ambiguous_evaluation = evaluate_adblock(&ambiguous);
        let ambiguous_finding =
            finding(&ambiguous_evaluation, "PB-D26").expect("two process names are ambiguous");
        assert_eq!(
            fact_text(ambiguous_finding, "processes"),
            None,
            "processes is a typed text list rather than display text"
        );

        let mut split_attribution = batch2_dns_base();
        let mut split_one =
            adblock_query("split.example", "blocked", NOW_U64 - 1_000, Some("one-app"));
        split_one.matched_pattern = Some("one.example".into());
        let mut split_two =
            adblock_query("split.example", "blocked", NOW_U64 - 900, Some("two-app"));
        split_two.matched_pattern = Some("two.example".into());
        split_attribution.recent_queries = vec![split_one, split_two];
        assert!(
            finding(&evaluate_adblock(&split_attribution), "PB-D26").is_none(),
            "different one-process aggregates must not be unioned into an ambiguity finding"
        );

        let mut mixed_attribution = batch2_dns_base();
        let mut mixed_attributed =
            adblock_query("mixed.example", "blocked", NOW_U64 - 1_000, Some("one-app"));
        mixed_attributed.matched_pattern = Some("attributed.example".into());
        let mut mixed_unattributed = adblock_query("mixed.example", "blocked", NOW_U64 - 900, None);
        mixed_unattributed.matched_pattern = Some("unattributed.example".into());
        mixed_attribution.recent_queries = vec![mixed_attributed, mixed_unattributed];
        assert!(
            finding(&evaluate_adblock(&mixed_attribution), "PB-D25").is_some(),
            "one unattributed blocked aggregate fires even when another aggregate has a process"
        );

        let mut repeated = batch2_dns_base();
        repeated.recent_queries = (0..20)
            .map(|_| adblock_query("retry.example", "blocked", NOW_U64 - 30_000, Some("app")))
            .collect();
        let repeated_evaluation = evaluate_adblock(&repeated);
        let retry = finding(&repeated_evaluation, "PB-D27")
            .expect("20 blocked queries inside one hour fire");
        assert_eq!(fact_integer(retry, "blocked_count_hour"), Some(20));
        assert_eq!(fact_integer(retry, "window_minutes"), Some(60));
        let mut below_repeated = batch2_dns_base();
        below_repeated.recent_queries = (0..19)
            .map(|_| adblock_query("retry.example", "blocked", NOW_U64 - 30_000, Some("app")))
            .collect();
        assert!(finding(&evaluate_adblock(&below_repeated), "PB-D27").is_none());
    }

    #[test]
    fn batch2_dns_distinct_count_share_and_broad_block_entry_cases() {
        let mut distinct = batch2_dns_base();
        distinct.recent_queries = (0..50)
            .map(|index| {
                adblock_query(
                    &format!("blocked{index}.example"),
                    "blocked",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            })
            .collect();
        let distinct_evaluation = evaluate_adblock(&distinct);
        let many = finding(&distinct_evaluation, "PB-D28").expect("50 distinct domains fire");
        assert_eq!(
            fact_integer(many, "distinct_blocked_domain_count"),
            Some(50)
        );

        let mut below_distinct = batch2_dns_base();
        below_distinct.recent_queries = (0..49)
            .map(|index| {
                adblock_query(
                    &format!("blocked{index}.example"),
                    "blocked",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            })
            .collect();
        assert!(finding(&evaluate_adblock(&below_distinct), "PB-D28").is_none());

        let mut large_share = batch2_dns_base();
        large_share.recent_queries = (0..25)
            .map(|_| {
                adblock_query(
                    "blocked-share.example",
                    "blocked",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            })
            .chain((0..25).map(|_| {
                adblock_query(
                    "allowed-share.example",
                    "allowed",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            }))
            .collect();
        let share_evaluation = evaluate_adblock(&large_share);
        let share = finding(&share_evaluation, "PB-D29").expect("50 percent blocked share fires");
        assert_eq!(fact_integer(share, "blocked_percent"), Some(50));
        assert_eq!(fact_integer(share, "retained_query_count"), Some(50));

        let mut lower_share = batch2_dns_base();
        lower_share.recent_queries = (0..19)
            .map(|_| {
                adblock_query(
                    "blocked-share.example",
                    "blocked",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            })
            .chain((0..31).map(|_| {
                adblock_query(
                    "allowed-share.example",
                    "allowed",
                    NOW_U64 - 1_000,
                    Some("app"),
                )
            }))
            .collect();
        assert!(
            finding(&evaluate_adblock(&lower_share), "PB-D29").is_none(),
            "38 percent is below the 40 percent threshold"
        );

        for pattern in ["*", "com", "*.com"] {
            let mut broad = batch2_dns_base();
            broad.personal_block_content = format!("{pattern}\n");
            let broad_evaluation = evaluate_adblock(&broad);
            let broad_finding = finding(&broad_evaluation, "PB-D30")
                .unwrap_or_else(|| panic!("broad pattern {pattern} must fire"));
            assert_eq!(fact_text(broad_finding, "pattern"), Some(pattern.into()));
            assert_eq!(fact_text(broad_finding, "domain"), Some(pattern.into()));
        }
        let mut narrow = batch2_dns_base();
        narrow.personal_block_content = "*.example.com\n".into();
        assert!(
            finding(&evaluate_adblock(&narrow), "PB-D30").is_none(),
            "a full wildcarded domain suffix is narrower than the deterministic broadness rule"
        );
        assert!(broad_block_entry("*.x.io"));
        assert!(broad_block_entry("||com^"));
        assert!(!broad_block_entry("x.io"));
        assert!(!broad_block_entry("0.0.0.0 com"));
    }

    #[test]
    fn batch2_gateway_inventory_quality_positive_and_negative_cases() {
        let mut unknown_gateway =
            network_device("mac:02:00:00:00:01:01", "02:00:00:00:01:01", "192.0.2.1");
        unknown_gateway.gateway = true;
        unknown_gateway.vendor.clear();
        unknown_gateway.kind = crate::network::DeviceKind::Router;
        unknown_gateway.confidence = 80;
        let evaluation = evaluate_inventory(&inventory(vec![unknown_gateway]));
        let vendor = finding(&evaluation, "PB-N06").expect("empty gateway vendor fires");
        assert_eq!(fact_text(vendor, "mac"), Some("02:00:00:00:01:01".into()));

        let mut meaningful =
            network_device("mac:02:00:00:00:01:02", "02:00:00:00:01:02", "192.0.2.2");
        meaningful.gateway = true;
        meaningful.kind = crate::network::DeviceKind::Router;
        meaningful.confidence = 80;
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![meaningful.clone()])),
                "PB-N06"
            )
            .is_none(),
            "a meaningful gateway vendor does not fire"
        );
        let mut private = meaningful.clone();
        private.id = "mac:02:00:00:00:01:02".into();
        private.vendor = crate::oui::PRIVATE_ADDRESS_LABEL.into();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![private])), "PB-N06").is_none(),
            "a private/randomized gateway address implements the explicit not_when clause"
        );

        let mut low_confidence = meaningful.clone();
        low_confidence.id = "mac:02:00:00:00:01:03".into();
        low_confidence.confidence = 49;
        let low_evaluation = evaluate_inventory(&inventory(vec![low_confidence]));
        let uncertain =
            finding(&low_evaluation, "PB-N07").expect("router confidence below 50 fires");
        assert_eq!(fact_integer(uncertain, "confidence"), Some(49));
        assert_eq!(fact_text(uncertain, "device_kind"), Some("router".into()));

        let mut wrong_kind = meaningful.clone();
        wrong_kind.id = "mac:02:00:00:00:01:04".into();
        wrong_kind.kind = crate::network::DeviceKind::Unknown;
        wrong_kind.confidence = 90;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![wrong_kind])), "PB-N07").is_some(),
            "a non-router gateway kind fires even at high confidence"
        );

        let mut confident = meaningful.clone();
        confident.id = "mac:02:00:00:00:01:05".into();
        confident.kind = crate::network::DeviceKind::Router;
        confident.confidence = 50;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![confident])), "PB-N07").is_none(),
            "exactly 50 percent router confidence is the negative boundary"
        );
    }

    #[test]
    fn batch2_gateway_count_presence_cases() {
        let mut first = network_device("mac:02:00:00:00:01:11", "02:00:00:00:01:11", "192.0.2.11");
        first.gateway = true;
        first.kind = crate::network::DeviceKind::Router;
        first.confidence = 90;
        let mut second = network_device("mac:02:00:00:00:01:12", "02:00:00:00:01:12", "192.0.2.12");
        second.gateway = true;
        second.kind = crate::network::DeviceKind::Router;
        second.confidence = 90;
        let multiple = evaluate_inventory(&inventory(vec![first.clone(), second]));
        let gateways = finding(&multiple, "PB-N08").expect("two gateway rows fire");
        assert_eq!(fact_integer(gateways, "gateway_count"), Some(2));
        assert!(
            fact_text(gateways, "device_id").is_some(),
            "the graph highlight target receives a deterministic device key"
        );

        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![first.clone()])),
                "PB-N08"
            )
            .is_none(),
            "one gateway does not fire"
        );
        assert!(
            finding(&evaluate_inventory(&inventory(vec![first])), "PB-N09").is_none(),
            "a visible gateway suppresses the no-gateway card"
        );

        let device = network_device("mac:02:00:00:00:01:13", "02:00:00:00:01:13", "192.0.2.13");
        let no_gateway = evaluate_inventory(&inventory(vec![device]));
        let missing = finding(&no_gateway, "PB-N09").expect("devices without a gateway fire");
        assert!(fact_text(missing, "device_id").is_some());
        assert!(
            finding(&evaluate_inventory(&inventory(Vec::new())), "PB-N09").is_none(),
            "empty inventory cannot prove that a network has no gateway"
        );
    }

    #[test]
    fn batch2_device_identity_quality_positive_and_negative_cases() {
        let mut no_mac = network_device("ip:192.0.2.21", "", "192.0.2.21");
        no_mac.gateway = false;
        let evaluation = evaluate_inventory(&inventory(vec![no_mac]));
        let missing_mac = finding(&evaluation, "PB-N10").expect("online address-only device fires");
        assert_eq!(fact_text(missing_mac, "address"), Some("192.0.2.21".into()));
        let mut with_mac =
            network_device("mac:02:00:00:00:01:21", "02:00:00:00:01:21", "192.0.2.21");
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![with_mac.clone()])),
                "PB-N10"
            )
            .is_none(),
            "MAC evidence suppresses the card"
        );
        with_mac.online = false;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![with_mac])), "PB-N10").is_none(),
            "offline rows do not fire"
        );

        let mut unnamed =
            network_device("mac:02:00:00:00:01:22", "02:00:00:00:01:22", "192.0.2.22");
        unnamed.hostname.clear();
        unnamed.mdns_name.clear();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![unnamed])), "PB-N11").is_some(),
            "no hostname or mDNS name fires"
        );
        let mut mdns_named =
            network_device("mac:02:00:00:00:01:23", "02:00:00:00:01:23", "192.0.2.23");
        mdns_named.hostname.clear();
        mdns_named.mdns_name = "printer.local".into();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![mdns_named])), "PB-N11").is_none(),
            "either name source is sufficient negative evidence"
        );

        let mut unknown =
            network_device("mac:02:00:00:00:01:24", "02:00:00:00:01:24", "192.0.2.24");
        unknown.kind = crate::network::DeviceKind::Unknown;
        unknown.user_label.clear();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![unknown])), "PB-N12").is_some(),
            "unknown online kind without a user label fires"
        );
        let mut labeled =
            network_device("mac:02:00:00:00:01:25", "02:00:00:00:01:25", "192.0.2.25");
        labeled.kind = crate::network::DeviceKind::Unknown;
        labeled.user_label = "Known device".into();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![labeled])), "PB-N12").is_none(),
            "a user label suppresses the card"
        );

        let mut low_confidence =
            network_device("mac:02:00:00:00:01:26", "02:00:00:00:01:26", "192.0.2.26");
        low_confidence.kind = crate::network::DeviceKind::Laptop;
        low_confidence.confidence = 39;
        let low_evaluation = evaluate_inventory(&inventory(vec![low_confidence]));
        let low = finding(&low_evaluation, "PB-N13").expect("confidence below 40 fires");
        assert_eq!(fact_integer(low, "confidence"), Some(39));
        let mut boundary =
            network_device("mac:02:00:00:00:01:27", "02:00:00:00:01:27", "192.0.2.27");
        boundary.kind = crate::network::DeviceKind::Laptop;
        boundary.confidence = 40;
        assert!(
            finding(&evaluate_inventory(&inventory(vec![boundary])), "PB-N13").is_none(),
            "exactly 40 is the negative boundary"
        );
        let mut overridden =
            network_device("mac:02:00:00:00:01:28", "02:00:00:00:01:28", "192.0.2.28");
        overridden.confidence = 0;
        overridden.user_kind = Some(crate::network::DeviceKind::Printer);
        assert!(
            finding(&evaluate_inventory(&inventory(vec![overridden])), "PB-N13").is_none(),
            "a user kind override suppresses low automatic confidence"
        );
    }

    #[test]
    fn batch2_shared_hostname_positive_negative_and_stable_facts() {
        let mut left = network_device("mac:02:00:00:00:01:31", "02:00:00:00:01:31", "192.0.2.31");
        left.hostname = "Printer.LAN.".into();
        let mut right = network_device("mac:02:00:00:00:01:32", "02:00:00:00:01:32", "192.0.2.32");
        right.hostname = "printer.lan".into();
        let evaluation = evaluate_inventory(&inventory(vec![left, right]));
        let shared = finding(&evaluation, "PB-N14").expect("normalized duplicate hostname fires");
        assert_eq!(fact_text(shared, "hostname"), Some("printer.lan".into()));
        assert!(fact_text(shared, "device_id").is_some());
        assert!(fact_text(shared, "other_device_id").is_some());

        let mut distinct_left =
            network_device("mac:02:00:00:00:01:33", "02:00:00:00:01:33", "192.0.2.33");
        distinct_left.hostname = "one.lan".into();
        let mut distinct_right =
            network_device("mac:02:00:00:00:01:34", "02:00:00:00:01:34", "192.0.2.34");
        distinct_right.hostname = "two.lan".into();
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![distinct_left, distinct_right])),
                "PB-N14"
            )
            .is_none(),
            "distinct hostnames do not fire"
        );

        let mut offline_left =
            network_device("mac:02:00:00:00:01:35", "02:00:00:00:01:35", "192.0.2.35");
        offline_left.hostname = "same.lan".into();
        offline_left.online = false;
        let mut online_right =
            network_device("mac:02:00:00:00:01:36", "02:00:00:00:01:36", "192.0.2.36");
        online_right.hostname = "same.lan".into();
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![offline_left, online_right])),
                "PB-N14"
            )
            .is_none(),
            "both devices must be online"
        );
    }

    #[test]
    fn batch2_positive_service_port_cards_have_required_device_prefill() {
        let cases = [
            (22_u16, "PB-N15", Severity::Medium),
            (80, "PB-N16", Severity::Medium),
            (443, "PB-N17", Severity::Low),
            (445, "PB-N18", Severity::Medium),
            (548, "PB-N19", Severity::Medium),
            (631, "PB-N20", Severity::Low),
            (9100, "PB-N21", Severity::Medium),
            (554, "PB-N22", Severity::Medium),
        ];
        for (port, kind, severity) in cases {
            let mut device =
                network_device("mac:02:00:00:00:02:01", "02:00:00:00:02:01", "192.0.2.101");
            device.open_ports = vec![port];
            let evaluation = evaluate_inventory(&inventory(vec![device]));
            let service = finding(&evaluation, kind)
                .unwrap_or_else(|| panic!("port {port} must fire {kind}"));
            assert_eq!(service.severity, severity);
            for key in ["device_id", "device_name", "address", "mac"] {
                assert!(
                    fact_text(service, key).is_some_and(|value| !value.is_empty()),
                    "{kind} must carry non-empty prefill fact {key}"
                );
            }

            let mut closed =
                network_device("mac:02:00:00:00:02:02", "02:00:00:00:02:02", "192.0.2.102");
            closed.open_ports.clear();
            assert!(
                finding(&evaluate_inventory(&inventory(vec![closed])), kind).is_none(),
                "{kind} must not fire without port {port}"
            );
        }
    }

    #[test]
    fn batch2_mdns_inventory_capacity_and_multiple_ipv4_cases() {
        let mut many_services =
            network_device("mac:02:00:00:00:02:11", "02:00:00:00:02:11", "192.0.2.111");
        many_services.mdns_services = (0..5)
            .map(|index| format!("_service{index}._tcp.local"))
            .collect();
        let evaluation = evaluate_inventory(&inventory(vec![many_services]));
        let services = finding(&evaluation, "PB-N23").expect("five mDNS services fire");
        assert_eq!(fact_integer(services, "mdns_service_count"), Some(5));

        let mut fewer_services =
            network_device("mac:02:00:00:00:02:12", "02:00:00:00:02:12", "192.0.2.112");
        fewer_services.mdns_services = (0..4)
            .map(|index| format!("_service{index}._tcp.local"))
            .collect();
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![fewer_services])),
                "PB-N23"
            )
            .is_none(),
            "four services do not meet the threshold"
        );

        let make_inventory_device = |index: usize| {
            let mut device = network_device(
                &format!(
                    "mac:02:00:00:{:02x}:{:02x}:{:02x}",
                    index >> 8,
                    index & 0xff,
                    0x99
                ),
                &format!(
                    "02:00:00:{:02x}:{:02x}:{:02x}",
                    index >> 8,
                    index & 0xff,
                    0x99
                ),
                &format!("10.0.{}.{}", index / 256, index % 256),
            );
            device.hostname = format!("device{index}.lan");
            device
        };
        let full_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES)
            .map(make_inventory_device)
            .collect::<Vec<_>>();
        let full_evaluation = evaluate_inventory(&inventory(full_devices));
        let capacity = finding(&full_evaluation, "PB-N24").expect("exact inventory capacity fires");
        assert_eq!(
            fact_integer(capacity, "network_device_count"),
            Some(snm_core::MAX_NETWORK_INVENTORY_DEVICES as i64)
        );
        let below_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES - 1)
            .map(make_inventory_device)
            .collect::<Vec<_>>();
        assert!(
            finding(&evaluate_inventory(&inventory(below_devices)), "PB-N24").is_none(),
            "one below inventory capacity does not fire"
        );

        let mut multiple_addresses =
            network_device("mac:02:00:00:00:02:13", "02:00:00:00:02:13", "192.0.2.113");
        multiple_addresses.ipv4_addresses = vec!["192.0.2.113".into(), "192.0.2.114".into()];
        let multiple_evaluation = evaluate_inventory(&inventory(vec![multiple_addresses]));
        let multiple = finding(&multiple_evaluation, "PB-N25").expect("two IPv4 addresses fire");
        assert_eq!(fact_integer(multiple, "ipv4_address_count"), Some(2));

        let one_address =
            network_device("mac:02:00:00:00:02:14", "02:00:00:00:02:14", "192.0.2.115");
        assert!(
            finding(&evaluate_inventory(&inventory(vec![one_address])), "PB-N25").is_none(),
            "one IPv4 address does not fire"
        );
    }

    fn tls_base_status() -> snm_core::TlsInspectionStatus {
        snm_core::TlsInspectionStatus {
            enabled: true,
            implementation_available: true,
            proxy_running: true,
            ca_present: true,
            ca_days_remaining: 365,
            ..snm_core::TlsInspectionStatus::default()
        }
    }

    fn evaluate_tls_status(
        status: &snm_core::TlsInspectionStatus,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                tls_status: Some(status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    fn tls_scope(
        id: &str,
        action: snm_core::TlsInspectionAction,
        value: &str,
        ports: Vec<PortRange>,
    ) -> snm_core::TlsInspectionScopeEntry {
        snm_core::TlsInspectionScopeEntry {
            id: id.into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action,
            value: value.into(),
            ports,
            ..snm_core::TlsInspectionScopeEntry::default()
        }
    }

    #[test]
    fn batch2_tls_service_state_positive_and_negative_cases() {
        let mut unavailable = tls_base_status();
        unavailable.implementation_available = false;
        assert!(finding(&evaluate_tls_status(&unavailable), "PB-L04").is_some());
        assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L04").is_none());
        let mut disabled = unavailable.clone();
        disabled.enabled = false;
        assert!(finding(&evaluate_tls_status(&disabled), "PB-L04").is_none());

        let mut proxy_down = tls_base_status();
        proxy_down.proxy_running = false;
        assert!(finding(&evaluate_tls_status(&proxy_down), "PB-L05").is_some());
        assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L05").is_none());

        let mut missing_ca = tls_base_status();
        missing_ca.ca_present = false;
        assert!(finding(&evaluate_tls_status(&missing_ca), "PB-L06").is_some());
        assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L06").is_none());

        let mut expired = tls_base_status();
        expired.ca_days_remaining = -2;
        let expired_evaluation = evaluate_tls_status(&expired);
        let expired_finding =
            finding(&expired_evaluation, "PB-L07").expect("negative remaining days mean expired");
        assert_eq!(fact_integer(expired_finding, "days"), Some(2));
        assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L07").is_none());

        let mut expires_soon = tls_base_status();
        expires_soon.ca_days_remaining = 29;
        let expires_soon_evaluation = evaluate_tls_status(&expires_soon);
        let soon = finding(&expires_soon_evaluation, "PB-L08").expect("29 remaining days fire");
        assert_eq!(fact_integer(soon, "days"), Some(29));
        let mut boundary = tls_base_status();
        boundary.ca_days_remaining = 30;
        assert!(
            finding(&evaluate_tls_status(&boundary), "PB-L08").is_none(),
            "exactly 30 days is outside the under-30-day window"
        );
        assert!(finding(&evaluate_tls_status(&expired), "PB-L08").is_none());

        let mut error = tls_base_status();
        error.last_error = "proxy bind failed".into();
        let tls_error_evaluation = evaluate_tls_status(&error);
        let error_finding = finding(&tls_error_evaluation, "PB-L09").expect("TLS error fires");
        assert_eq!(
            fact_text(error_finding, "error"),
            Some("proxy bind failed".into())
        );
        assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L09").is_none());
    }

    #[test]
    fn batch2_tls_scope_quality_overlap_capacity_and_flow_truncation() {
        let mut all_ports = tls_base_status();
        all_ports.config.scope = vec![tls_scope(
            "inspect-all",
            snm_core::TlsInspectionAction::Inspect,
            "example.com",
            Vec::new(),
        )];
        let all_ports_evaluation = evaluate_tls_status(&all_ports);
        let broad = finding(&all_ports_evaluation, "PB-L10").expect("empty inspect ports fire");
        assert_eq!(fact_text(broad, "domain"), Some("example.com".into()));

        let mut explicit_ports = tls_base_status();
        explicit_ports.config.scope = vec![tls_scope(
            "inspect-443",
            snm_core::TlsInspectionAction::Inspect,
            "example.com",
            vec![PortRange::single(443)],
        )];
        assert!(
            finding(&evaluate_tls_status(&explicit_ports), "PB-L10").is_none(),
            "explicit ports are the negative case"
        );

        let mut overlap = tls_base_status();
        overlap.config.scope = vec![
            tls_scope(
                "pass-parent",
                snm_core::TlsInspectionAction::PassThrough,
                "example.com",
                vec![PortRange::single(443)],
            ),
            tls_scope(
                "inspect-child",
                snm_core::TlsInspectionAction::Inspect,
                "shop.example.com",
                vec![PortRange::single(443)],
            ),
        ];
        let overlap_evaluation = evaluate_tls_status(&overlap);
        let overlapping = finding(&overlap_evaluation, "PB-L11").expect("domain overlap fires");
        assert_eq!(fact_text(overlapping, "domain"), Some("example.com".into()));
        assert_eq!(
            fact_text(overlapping, "inspect_domain"),
            Some("shop.example.com".into())
        );

        let mut distinct = tls_base_status();
        distinct.config.scope = vec![
            tls_scope(
                "pass-one",
                snm_core::TlsInspectionAction::PassThrough,
                "one.example",
                vec![PortRange::single(443)],
            ),
            tls_scope(
                "inspect-two",
                snm_core::TlsInspectionAction::Inspect,
                "two.example",
                vec![PortRange::single(443)],
            ),
        ];
        assert!(finding(&evaluate_tls_status(&distinct), "PB-L11").is_none());

        let mut full_scopes = tls_base_status();
        full_scopes.config.scope = (0..snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES)
            .map(|index| {
                tls_scope(
                    &format!("scope-{index:03}"),
                    snm_core::TlsInspectionAction::PassThrough,
                    &format!("scope{index}.example"),
                    vec![PortRange::single(443)],
                )
            })
            .collect();
        let full_evaluation = evaluate_tls_status(&full_scopes);
        let capacity = finding(&full_evaluation, "PB-L12").expect("exact scope capacity fires");
        assert_eq!(
            fact_integer(capacity, "tls_scope_count"),
            Some(snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES as i64)
        );

        let mut below_scopes = tls_base_status();
        below_scopes.config.scope = full_scopes.config.scope[..255].to_vec();
        assert!(
            finding(&evaluate_tls_status(&below_scopes), "PB-L12").is_none(),
            "255 scopes do not fire"
        );

        let mut truncated_flows = tls_base_status();
        truncated_flows.recent_flows = (0..257)
            .map(|index| snm_core::TlsFlowDecision {
                remote: format!("192.0.2.{index}:443"),
                host: format!("flow{index}.example"),
                port: 443,
                state: "inspected".into(),
                detail: "test".into(),
                time_unix_ms: NOW_U64 - index as u64,
            })
            .collect();
        let flow_evaluation = evaluate_tls_status(&truncated_flows);
        let truncated = finding(&flow_evaluation, "PB-L13")
            .expect("one TLS flow beyond the collector bound fires");
        assert_eq!(
            fact_integer(truncated, "omitted_tls_flow_row_count"),
            Some(1)
        );

        let mut exact_flows = tls_base_status();
        exact_flows.recent_flows = truncated_flows.recent_flows[..256].to_vec();
        assert!(
            finding(&evaluate_tls_status(&exact_flows), "PB-L13").is_none(),
            "exactly fitting the flow bound is not truncation"
        );
    }

    #[test]
    fn golden_fixture_is_deterministic_across_all_supported_groups() {
        let mut new = network_device("mac:02:00:00:00:00:41", "02:00:00:00:00:41", "192.0.2.41");
        new.first_seen = (NOW - 30 * 60 * 1000) / 1000;

        let mut open = network_device("mac:02:00:00:00:00:42", "02:00:00:00:00:42", "192.0.2.42");
        open.open_ports = vec![5000, 9000, 10000, 10001, 10002, 10003];

        let mut conflict_left = conflict_device("mac:02:00:00:00:00:43", "02:00:00:00:00:43");
        let mut conflict_right = conflict_device("mac:02:00:00:00:00:44", "02:00:00:00:00:44");

        let mut unknown =
            network_device("mac:02:00:00:00:00:45", "02:00:00:00:00:45", "192.0.2.45");
        unknown.vendor.clear();
        unknown.user_label.clear();

        for device in [
            &mut new,
            &mut open,
            &mut conflict_left,
            &mut conflict_right,
            &mut unknown,
        ] {
            device.kind = crate::network::DeviceKind::Laptop;
            device.confidence = 90;
        }
        let mut gateway = network_device("mac:02:00:00:00:00:46", "02:00:00:00:00:46", "192.0.2.1");
        gateway.gateway = true;
        gateway.kind = crate::network::DeviceKind::Router;
        gateway.confidence = 90;

        let inventory = inventory(vec![
            new,
            open,
            conflict_left,
            conflict_right,
            unknown,
            gateway,
        ]);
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
                "PB-D06", "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-T03", "PB-T16", "PB-D01",
                "PB-D07", "PB-N05",
            ]
        );
        assert_eq!(first.findings.len(), 10);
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

    fn list_update_failure_rows(
        list_id: u32,
        reasons: &[StatusReasonCode],
    ) -> Vec<StatusHistoryRow> {
        reasons
            .iter()
            .enumerate()
            .map(|(index, reason)| StatusHistoryRow {
                ts_ms: NOW - 10_000 + index as i64,
                source: StatusHistorySource::ListUpdate,
                subject: list_id.to_string(),
                state: StatusHistoryState::Fail,
                reason_code: *reason,
                detail_int: Some(index as i64 + 1),
            })
            .collect()
    }

    fn evaluate_adblock_with_status_history(
        status: &AdblockStatus,
        rows: Option<Vec<StatusHistoryRow>>,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let history = rows.map(status_history_snapshot_for_test);
        let snapshot = collect_facts(
            FactCollectorInput {
                adblock_status: Some(status),
                status_history: history.as_ref(),
                app_uptime_ms: Some(120_000),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    #[test]
    fn d02_list_update_failures_positive_boundary_reasons_missing_and_sensitivity() {
        let status = adblock_status(vec![adblock_list(7, "Custom", true, NOW_U64, 0)], "");
        let three_http = list_update_failure_rows(
            7,
            &[
                StatusReasonCode::HttpStatus,
                StatusReasonCode::HttpStatus,
                StatusReasonCode::HttpStatus,
            ],
        );
        let evaluation = evaluate_adblock_with_status_history(
            &status,
            Some(three_http),
            AssistantSensitivity::Normal,
        );
        let fires = finding(&evaluation, "PB-D02").expect("exactly three countable failures fires");
        assert_eq!(fact_text(fires, "list_name"), Some("List 7".into()));
        assert_eq!(fact_text(fires, "reason"), Some("http_status".into()));
        assert_eq!(fact_integer(fires, "attempts"), Some(3));

        let two_failures =
            list_update_failure_rows(7, &[StatusReasonCode::Timeout, StatusReasonCode::Timeout]);
        assert!(
            finding(
                &evaluate_adblock_with_status_history(
                    &status,
                    Some(two_failures),
                    AssistantSensitivity::Normal,
                ),
                "PB-D02"
            )
            .is_none(),
            "two failures is below the Normal boundary"
        );

        let network_only = list_update_failure_rows(
            7,
            &[
                StatusReasonCode::Network,
                StatusReasonCode::Network,
                StatusReasonCode::Network,
            ],
        );
        assert!(
            finding(
                &evaluate_adblock_with_status_history(
                    &status,
                    Some(network_only),
                    AssistantSensitivity::Normal,
                ),
                "PB-D02"
            )
            .is_none(),
            "the owner-approved no-network fallback excludes network failures"
        );
        let mixed = list_update_failure_rows(
            7,
            &[
                StatusReasonCode::HttpStatus,
                StatusReasonCode::Network,
                StatusReasonCode::Timeout,
            ],
        );
        assert!(
            finding(
                &evaluate_adblock_with_status_history(
                    &status,
                    Some(mixed),
                    AssistantSensitivity::Normal,
                ),
                "PB-D02"
            )
            .is_none(),
            "a network failure breaks the countable offline-excluded streak"
        );

        assert!(
            finding(
                &evaluate_adblock_with_status_history(&status, None, AssistantSensitivity::Normal),
                "PB-D02"
            )
            .is_none(),
            "missing list-update history does not guess failures"
        );

        let low = evaluate_adblock_with_status_history(
            &status,
            Some(list_update_failure_rows(
                7,
                &[
                    StatusReasonCode::Parse,
                    StatusReasonCode::Parse,
                    StatusReasonCode::Parse,
                ],
            )),
            AssistantSensitivity::Low,
        );
        assert!(
            finding(&low, "PB-D02").is_none(),
            "Low sensitivity doubles the consecutive-failure threshold to six"
        );
        let high = evaluate_adblock_with_status_history(
            &status,
            Some(list_update_failure_rows(7, &[StatusReasonCode::Parse])),
            AssistantSensitivity::High,
        );
        assert!(
            finding(&high, "PB-D02").is_some(),
            "High sensitivity halves the threshold to one without reaching zero"
        );

        let disabled = adblock_status(vec![adblock_list(7, "Custom", false, NOW_U64, 0)], "");
        let disabled_evaluation = evaluate_adblock_with_status_history(
            &disabled,
            Some(list_update_failure_rows(
                7,
                &[
                    StatusReasonCode::HttpStatus,
                    StatusReasonCode::HttpStatus,
                    StatusReasonCode::HttpStatus,
                ],
            )),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&disabled_evaluation, "PB-D02").is_none(),
            "the approved card is limited to an enabled list"
        );
    }

    #[test]
    fn t05_first_network_use_fires_at_boundaries_and_respects_missing_facts() {
        let item = active_scorecard_item(443);
        let history = network_history_snapshot(
            NOW - NEW_APP_FIRST_USE_WINDOW_MS,
            None,
            vec![(443, NOW - NEW_APP_FIRST_USE_WINDOW_MS, 1)],
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &history, None, AssistantSensitivity::Normal);
        let first_use = finding(&evaluation, "PB-T05").expect("boundary first use fires");
        assert_eq!(fact_text(first_use, "app"), Some("Risky App".into()));
        assert_eq!(
            fact_text(first_use, "destination"),
            Some("bad.example".into())
        );
        assert_eq!(
            fact_integer(first_use, "first_ever_seen_ms"),
            Some(NOW - NEW_APP_FIRST_USE_WINDOW_MS)
        );

        let mut old_history = history.clone();
        old_history
            .apps
            .get_mut("risky.app")
            .expect("app fixture")
            .first_seen_ms = NOW - NEW_APP_FIRST_USE_WINDOW_MS - 1;
        let evaluation =
            evaluate_scorecard_history(&item, &old_history, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T05").is_none());

        let mut young_store = history.clone();
        young_store.history_since_ms = Some(NOW - NETWORK_HISTORY_MIN_AGE_MS + 1);
        let evaluation =
            evaluate_scorecard_history(&item, &young_store, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T05").is_none());

        let missing = NetworkHistorySnapshot {
            history_since_ms: Some(NOW - NETWORK_HISTORY_MIN_AGE_MS),
            ..NetworkHistorySnapshot::default()
        };
        let evaluation =
            evaluate_scorecard_history(&item, &missing, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T05").is_none());

        let mut unproven_direction_item = item.clone();
        unproven_direction_item.active_outbound_initiation_observed = false;
        let evaluation = evaluate_scorecard_history(
            &unproven_direction_item,
            &history,
            None,
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T05").is_none(),
            "off-computer socket evidence without positive outbound initiation does not fire"
        );
    }

    #[test]
    fn t05_catalog_identified_recent_install_suppresses_and_sensitivity_scales_store_age() {
        let mut item = active_scorecard_item(443);
        item.catalog_entry_name = "catalog-entry".into();
        let first_seen = NOW - 60_000;
        let suppressing = network_history_snapshot(
            first_seen,
            Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS),
            vec![(443, first_seen, 1)],
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &suppressing, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T05").is_none());

        let older_install = network_history_snapshot(
            first_seen,
            Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS + 1),
            vec![(443, first_seen, 1)],
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &older_install, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T05").is_some());

        let high_half_window = network_history_snapshot(
            first_seen,
            Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS / 2 + 1),
            vec![(443, first_seen, 1)],
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &high_half_window, None, AssistantSensitivity::High);
        assert!(
            finding(&evaluation, "PB-T05").is_some(),
            "High sensitivity halves the install/update suppression window"
        );
        let low_double_window = network_history_snapshot(
            first_seen,
            Some(
                first_seen
                    + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS
                    + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS / 2,
            ),
            vec![(443, first_seen, 1)],
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &low_double_window, None, AssistantSensitivity::Low);
        assert!(
            finding(&evaluation, "PB-T05").is_none(),
            "Low sensitivity doubles the install/update suppression window"
        );

        let eight_day_store = network_history_snapshot(
            first_seen,
            Some(first_seen - 10 * DAY_MS),
            vec![(443, first_seen, 1)],
            NOW - 8 * DAY_MS,
        );
        let low =
            evaluate_scorecard_history(&item, &eight_day_store, None, AssistantSensitivity::Low);
        assert!(finding(&low, "PB-T05").is_none());
        let four_day_store = network_history_snapshot(
            first_seen,
            Some(first_seen - 10 * DAY_MS),
            vec![(443, first_seen, 1)],
            NOW - 4 * DAY_MS,
        );
        let high =
            evaluate_scorecard_history(&item, &four_day_store, None, AssistantSensitivity::High);
        assert!(finding(&high, "PB-T05").is_some());
    }

    #[test]
    fn t06_first_recorded_port_use_fires_at_app_history_boundary_and_respects_missing_facts() {
        let item = active_scorecard_item(8443);
        let status = firewall_status_with_rules(Vec::new());
        let history = network_history_snapshot(
            NOW - APP_PORT_HISTORY_MIN_AGE_MS,
            None,
            vec![(8443, NOW, 5)],
            NOW - 30 * DAY_MS,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &history,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        let unusual = finding(&evaluation, "PB-T06").expect("boundary app history fires");
        assert_eq!(fact_integer(unusual, "port"), Some(8443));
        assert_eq!(fact_text(unusual, "proto"), Some("tcp".into()));
        assert_eq!(fact_integer(unusual, "port_use_count"), Some(5));
        assert_eq!(
            fact_text(unusual, "port_first_use_evidence"),
            Some("first_recorded_use".into())
        );
        assert_eq!(
            fact_bool(unusual, "catalog_expected_ports_available"),
            Some(false)
        );

        let mut young_app = history.clone();
        young_app
            .apps
            .get_mut("risky.app")
            .expect("app fixture")
            .first_seen_ms = NOW - APP_PORT_HISTORY_MIN_AGE_MS + 1;
        let evaluation = evaluate_scorecard_history(
            &item,
            &young_app,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(finding(&evaluation, "PB-T06").is_none());

        let missing_port = network_history_snapshot(
            NOW - APP_PORT_HISTORY_MIN_AGE_MS,
            None,
            Vec::new(),
            NOW - 30 * DAY_MS,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &missing_port,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(finding(&evaluation, "PB-T06").is_none());

        let exact_first_use_window = network_history_snapshot(
            NOW - 40 * DAY_MS,
            None,
            vec![(8443, NOW - APP_PORT_FIRST_USE_WINDOW_MS, 5)],
            NOW - 40 * DAY_MS,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &exact_first_use_window,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_some(),
            "the exact 24-hour first-recorded-use boundary fires even after repeated starts"
        );
        let outside_first_use_window = network_history_snapshot(
            NOW - 40 * DAY_MS,
            None,
            vec![(8443, NOW - APP_PORT_FIRST_USE_WINDOW_MS - 1, 5)],
            NOW - 40 * DAY_MS,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &outside_first_use_window,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "a first use one millisecond outside the recency window does not fire"
        );
    }

    #[test]
    fn t06_reused_port_after_thirty_day_gap_fires_without_count_proxy() {
        let item = active_scorecard_item(8443);
        let status = firewall_status_with_rules(Vec::new());
        let mut history = network_history_snapshot(
            NOW - 80 * DAY_MS,
            None,
            vec![(8443, NOW - 70 * DAY_MS, 3)],
            NOW - 90 * DAY_MS,
        );
        mark_network_port_reuse(&mut history, 8443, NOW - APP_PORT_INACTIVITY_WINDOW_MS, NOW);
        let evaluation = evaluate_scorecard_history(
            &item,
            &history,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        let unusual = finding(&evaluation, "PB-T06").expect("exact reuse gap fires");
        assert_eq!(
            fact_text(unusual, "port_first_use_evidence"),
            Some("reuse_after_gap".into())
        );
        assert_eq!(
            fact_integer(unusual, "port_reuse_gap_ms"),
            Some(APP_PORT_INACTIVITY_WINDOW_MS)
        );

        let repeated_without_gap = network_history_snapshot(
            NOW - 80 * DAY_MS,
            None,
            vec![(8443, NOW - 70 * DAY_MS, 3)],
            NOW - 90 * DAY_MS,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &repeated_without_gap,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "an old port with no qualifying reuse gap does not fire merely because count is greater than one"
        );

        let mut inside_reuse_window = history.clone();
        mark_network_port_reuse(
            &mut inside_reuse_window,
            8443,
            NOW - APP_PORT_INACTIVITY_WINDOW_MS + 1,
            NOW,
        );
        let evaluation = evaluate_scorecard_history(
            &item,
            &inside_reuse_window,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "a gap one millisecond shorter than thirty days does not fire"
        );

        let mut stale_reuse = network_history_snapshot(
            NOW - 90 * DAY_MS,
            None,
            vec![(8443, NOW - 85 * DAY_MS, 3)],
            NOW - 95 * DAY_MS,
        );
        mark_network_port_reuse(&mut stale_reuse, 8443, NOW - 61 * DAY_MS, NOW - 31 * DAY_MS);
        let evaluation = evaluate_scorecard_history(
            &item,
            &stale_reuse,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "a qualifying reuse outside the 24-hour recency window is stale evidence"
        );
    }

    #[test]
    fn t06_reuse_gap_scales_with_sensitivity() {
        let item = active_scorecard_item(8443);
        let status = firewall_status_with_rules(Vec::new());
        let mut history = network_history_snapshot(
            NOW - 90 * DAY_MS,
            None,
            vec![(8443, NOW - 85 * DAY_MS, 2)],
            NOW - 95 * DAY_MS,
        );
        mark_network_port_reuse(&mut history, 8443, NOW - 20 * DAY_MS, NOW);
        for (sensitivity, expected) in [
            (AssistantSensitivity::Low, false),
            (AssistantSensitivity::Normal, false),
            (AssistantSensitivity::High, true),
        ] {
            let evaluation =
                evaluate_scorecard_history(&item, &history, Some(&status), sensitivity);
            assert_eq!(
                finding(&evaluation, "PB-T06").is_some(),
                expected,
                "twenty-day reuse gap at {sensitivity:?}"
            );
        }

        let mut wide_gap = network_history_snapshot(
            NOW - 90 * DAY_MS,
            None,
            vec![(8443, NOW - 85 * DAY_MS, 2)],
            NOW - 95 * DAY_MS,
        );
        mark_network_port_reuse(&mut wide_gap, 8443, NOW - 60 * DAY_MS, NOW);
        for sensitivity in [
            AssistantSensitivity::Low,
            AssistantSensitivity::Normal,
            AssistantSensitivity::High,
        ] {
            let evaluation =
                evaluate_scorecard_history(&item, &wide_gap, Some(&status), sensitivity);
            assert!(
                finding(&evaluation, "PB-T06").is_some(),
                "sixty-day reuse gap at {sensitivity:?}"
            );
        }

        let mut recent_but_too_old_for_low = wide_gap.clone();
        let reused_at_ms = NOW - 20 * 60 * 60 * 1000;
        mark_network_port_reuse(
            &mut recent_but_too_old_for_low,
            8443,
            reused_at_ms - 60 * DAY_MS,
            reused_at_ms,
        );
        for (sensitivity, expected) in [
            (AssistantSensitivity::Low, false),
            (AssistantSensitivity::Normal, true),
            (AssistantSensitivity::High, true),
        ] {
            let evaluation = evaluate_scorecard_history(
                &item,
                &recent_but_too_old_for_low,
                Some(&status),
                sensitivity,
            );
            assert_eq!(
                finding(&evaluation, "PB-T06").is_some(),
                expected,
                "twenty-hour-old reuse evidence at {sensitivity:?}"
            );
        }
    }

    #[test]
    fn t06_user_allow_rule_suppresses_exact_port_and_sensitivity_scales_app_history() {
        let item = active_scorecard_item(8443);
        let history = network_history_snapshot(
            NOW - 20 * DAY_MS,
            None,
            vec![(8443, NOW, 2)],
            NOW - 30 * DAY_MS,
        );
        let allowed = FirewallRule {
            id: "allow-risky-8443".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            program: Some("/opt/risky".into()),
            remote_port: Some(8443),
            protocol: Some("tcp".into()),
            ..FirewallRule::default()
        };
        let status = firewall_status_with_rules(vec![allowed]);
        let evaluation = evaluate_scorecard_history(
            &item,
            &history,
            Some(&status),
            AssistantSensitivity::Normal,
        );
        assert!(finding(&evaluation, "PB-T06").is_none());

        let tcp_udp_status = firewall_status_with_rules(vec![FirewallRule {
            id: "allow-risky-tcp-udp".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            program: Some("/opt/risky".into()),
            remote_port: Some(8443),
            protocol: Some("tcp_udp".into()),
            ..FirewallRule::default()
        }]);
        let evaluation = evaluate_scorecard_history(
            &item,
            &history,
            Some(&tcp_udp_status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "the existing tcp_udp rule protocol value covers a tcp port"
        );

        let mut wrong_program_status = firewall_status_with_rules(Vec::new());
        wrong_program_status.rules.push(FirewallRule {
            id: "allow-other-8443".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            program: Some("/opt/other".into()),
            remote_port: Some(8443),
            protocol: Some("tcp".into()),
            ..FirewallRule::default()
        });
        let evaluation = evaluate_scorecard_history(
            &item,
            &history,
            Some(&wrong_program_status),
            AssistantSensitivity::Normal,
        );
        assert!(finding(&evaluation, "PB-T06").is_some());

        let empty_status = firewall_status_with_rules(Vec::new());
        let low = evaluate_scorecard_history(
            &item,
            &history,
            Some(&empty_status),
            AssistantSensitivity::Low,
        );
        assert!(finding(&low, "PB-T06").is_none());
        let high = evaluate_scorecard_history(
            &item,
            &history,
            Some(&empty_status),
            AssistantSensitivity::High,
        );
        assert!(finding(&high, "PB-T06").is_some());
    }

    #[test]
    fn t06_does_not_fire_when_firewall_rule_facts_are_unavailable() {
        let item = active_scorecard_item(8443);
        let history = network_history_snapshot(
            NOW - 20 * DAY_MS,
            None,
            vec![(8443, NOW, 2)],
            NOW - 30 * DAY_MS,
        );
        let evaluation =
            evaluate_scorecard_history(&item, &history, None, AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T06").is_none());

        let mut unproven_direction_item = item.clone();
        unproven_direction_item.active_outbound_initiation_observed = false;
        let empty_status = firewall_status_with_rules(Vec::new());
        let evaluation = evaluate_scorecard_history(
            &unproven_direction_item,
            &history,
            Some(&empty_status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "off-computer socket evidence without positive outbound initiation does not fire"
        );

        let mut multi_port_item = item.clone();
        multi_port_item.ports = vec![8443, 9443];
        let evaluation = evaluate_scorecard_history(
            &multi_port_item,
            &history,
            Some(&empty_status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "item-level initiation evidence cannot be attributed exactly across multiple ports"
        );

        let mut udp_item = item.clone();
        udp_item.proto = "udp".into();
        let mut udp_history = history.clone();
        if let Some(mut row) =
            udp_history
                .ports
                .remove(&("risky.app".to_string(), "tcp".to_string(), 8443))
        {
            row.proto = "udp".into();
            udp_history
                .ports
                .insert(("risky.app".to_string(), "udp".to_string(), 8443), row);
        }
        let evaluation = evaluate_scorecard_history(
            &udp_item,
            &udp_history,
            Some(&empty_status),
            AssistantSensitivity::Normal,
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "the ordinary socket table does not positively prove UDP initiation"
        );
    }

    #[test]
    fn dt20_upgrade_empty_store_one_thousand_apps_do_not_fire_before_store_min_age() {
        let mut items = Vec::new();
        let mut history = NetworkHistorySnapshot {
            history_since_ms: Some(NOW - NETWORK_HISTORY_MIN_AGE_MS + 1),
            ..NetworkHistorySnapshot::default()
        };
        for index in 0..1000_u32 {
            let app_key = format!("upgrade{index:04}.app");
            let mut item = active_scorecard_item(5900);
            item.item_key = format!("{app_key}|endpoint{index}.example.test");
            item.app_key = app_key.clone();
            item.host_key = format!("endpoint{index}.example.test");
            item.app_name = format!("Upgrade {index}");
            item.destination = item.host_key.clone();
            item.exe = format!("/opt/{app_key}");
            items.push(item);
            history.apps.insert(
                app_key.clone(),
                NetworkHistoryApp {
                    app_key: app_key.clone(),
                    first_seen_ms: NOW,
                    last_seen_ms: NOW,
                    days_seen: 1,
                    exe_mtime_ms: None,
                },
            );
            history.ports.insert(
                (app_key.clone(), "tcp".into(), 5900),
                NetworkHistoryPort {
                    app_key,
                    proto: "tcp".into(),
                    port: 5900,
                    first_seen_ms: NOW,
                    last_seen_ms: NOW,
                    count: 1,
                },
            );
        }
        let firewall = firewall_status_with_rules(Vec::new());
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&firewall),
                scorecard_items: Some(items.as_slice()),
                network_history: Some(&history),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let evaluation = evaluate_snapshot(&snapshot);
        assert!(
            finding(&evaluation, "PB-T05").is_none(),
            "1000 newly observed upgrade apps must not produce T05 during the first seven store days"
        );
        assert!(
            finding(&evaluation, "PB-T06").is_none(),
            "1000 newly observed upgrade apps must not produce T06 during the first seven store days"
        );
    }

    fn rolling_window_snapshot(count: usize, coverage_ms: i64) -> RollingWindowsSnapshot {
        let mut apps = BTreeMap::new();
        apps.insert(
            "risky.app".to_string(),
            RollingAppDestinationSummary {
                app_key: "risky.app".into(),
                app_display: "Risky App".into(),
                distinct_destinations: count,
                ring_entries: count,
                oldest_event_ms: Some(NOW - 9 * 60 * 1000),
                newest_event_ms: Some(NOW - 1_000),
            },
        );
        RollingWindowsSnapshot {
            started_ms: Some(NOW - coverage_ms),
            collected_at_ms: NOW,
            window_covered_ms: coverage_ms.max(0) as u64,
            active_connection_overflow_recent: false,
            evicted_apps: 0,
            apps,
        }
    }

    fn evaluate_rolling_window(
        rolling: &RollingWindowsSnapshot,
        items: &[ScoredItem],
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                rolling_windows: Some(rolling),
                scorecard_items: (!items.is_empty()).then_some(items),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    #[test]
    fn t07_many_destinations_fires_at_boundary_with_window_facts() {
        let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
        let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
        let finding = finding(&evaluation, "PB-T07").expect("40 distinct destinations fires");
        assert_eq!(fact_integer(finding, "count"), Some(40));
        assert_eq!(fact_integer(finding, "minutes"), Some(10));
        assert_eq!(
            fact_integer(finding, "window_covered_ms"),
            Some(10 * 60 * 1000)
        );
        assert_eq!(
            fact_integer(finding, "window_length_ms"),
            Some(10 * 60 * 1000)
        );
        assert_eq!(fact_text(finding, "app").as_deref(), Some("Risky App"));
        assert_eq!(fact_text(finding, "app_key").as_deref(), Some("risky.app"));
    }

    #[test]
    fn t07_many_destinations_does_not_fire_below_boundary_or_without_full_coverage() {
        for (count, coverage) in [(39, 10 * 60 * 1000), (40, 10 * 60 * 1000 - 1)] {
            let rolling = rolling_window_snapshot(count, coverage);
            let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
            assert!(
                finding(&evaluation, "PB-T07").is_none(),
                "count={count} coverage={coverage} must not fire"
            );
        }
    }

    #[test]
    fn t07_missing_rolling_source_or_active_overflow_does_not_fire() {
        let snapshot = collect_facts(FactCollectorInput::default(), UnixMillis(NOW));
        assert!(finding(&evaluate_snapshot(&snapshot), "PB-T07").is_none());

        let mut rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
        rolling.active_connection_overflow_recent = true;
        let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
        assert!(finding(&evaluation, "PB-T07").is_none());
    }

    #[test]
    fn t07_sensitivity_scales_only_the_destination_count_threshold() {
        for (sensitivity, count, expected) in [
            (AssistantSensitivity::Low, 40, false),
            (AssistantSensitivity::Low, 80, true),
            (AssistantSensitivity::Normal, 40, true),
            (AssistantSensitivity::High, 19, false),
            (AssistantSensitivity::High, 20, true),
        ] {
            let rolling = rolling_window_snapshot(count, 10 * 60 * 1000);
            let evaluation = evaluate_rolling_window(&rolling, &[], sensitivity);
            assert_eq!(
                finding(&evaluation, "PB-T07").is_some(),
                expected,
                "{sensitivity:?} count={count}"
            );
        }
    }

    #[test]
    fn t07_exact_catalog_application_kinds_are_suppressed() {
        for (category, background_class) in [
            ("web-browser", ""),
            ("email", ""),
            ("cloud-sync", ""),
            ("update", ""),
            ("", "updater"),
        ] {
            let mut item = scored_item(ScoreBand::Review, 1, Vec::new());
            item.catalog_category = category.into();
            item.catalog_background_class = background_class.into();
            let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
            let evaluation =
                evaluate_rolling_window(&rolling, &[item], AssistantSensitivity::Normal);
            assert!(
                finding(&evaluation, "PB-T07").is_none(),
                "category={category} background={background_class} suppresses T07"
            );
        }
    }

    #[test]
    fn t07_uncatalogued_or_non_excluded_catalog_apps_still_fire() {
        for (category, background_class) in [("", ""), ("security", ""), ("", "interactive")] {
            let mut item = scored_item(ScoreBand::Review, 1, Vec::new());
            item.catalog_category = category.into();
            item.catalog_background_class = background_class.into();
            let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
            let evaluation =
                evaluate_rolling_window(&rolling, &[item], AssistantSensitivity::Normal);
            let finding = finding(&evaluation, "PB-T07").unwrap_or_else(|| {
                panic!("category={category} background={background_class} does not suppress T07")
            });
            assert_eq!(
                fact_text(finding, "catalog_category").as_deref(),
                Some(category)
            );
            assert_eq!(
                fact_text(finding, "catalog_background_class").as_deref(),
                Some(background_class)
            );
        }
    }

    fn evaluate_daily_counter_fixture(
        status: &AdblockStatus,
        counters: &crate::assistant::daily_counters::DailyCounterSnapshot,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        evaluate_daily_counter_fixture_with_firewall(status, counters, sensitivity, None)
    }

    fn evaluate_daily_counter_fixture_with_firewall(
        status: &AdblockStatus,
        counters: &crate::assistant::daily_counters::DailyCounterSnapshot,
        sensitivity: AssistantSensitivity,
        firewall_status: Option<&FirewallDaemonStatus>,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status,
                adblock_status: Some(status),
                daily_counters: Some(counters),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    fn daily_counter_fixture(
        history_age_ms: i64,
        domains: Vec<crate::assistant::daily_counters::DailyDomainCounter>,
        threats: Vec<crate::assistant::daily_counters::DailyThreatCounter>,
    ) -> crate::assistant::daily_counters::DailyCounterSnapshot {
        crate::assistant::daily_counters::DailyCounterSnapshot {
            history_since_ms: Some(NOW - history_age_ms),
            domains,
            threats,
            domain_rows_truncated: 0,
            threat_rows_truncated: 0,
        }
    }

    #[test]
    fn d03_exact_daily_count_sensitivity_missing_history_and_allowlist() {
        let mut status = adblock_status(vec![adblock_list(1, "security", true, NOW_U64, 0)], "");
        status.recent_queries = vec![adblock_query("heavy.example", "blocked", NOW_U64 - 1, None)];
        let counters = daily_counter_fixture(
            8 * DAY_MS,
            vec![crate::assistant::daily_counters::DailyDomainCounter {
                domain: "heavy.example".into(),
                total_7d: 600,
                blocked_24h: 600,
                listed_7d: 600,
            }],
            Vec::new(),
        );
        let evaluation =
            evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
        let card = finding(&evaluation, "PB-D03").expect("500+ exact blocked lookups fires");
        assert_eq!(fact_integer(card, "count"), Some(600));
        assert_eq!(fact_integer(card, "hours"), Some(24));

        let mut boundary = counters.clone();
        boundary.domains[0].blocked_24h = 500;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
                "PB-D03"
            )
            .is_some(),
            "exact 500 boundary fires"
        );
        boundary.domains[0].blocked_24h = 499;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
                "PB-D03"
            )
            .is_none(),
            "499 does not fire"
        );

        let low = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Low);
        assert!(
            finding(&low, "PB-D03").is_none(),
            "Low doubles the 500 threshold"
        );
        let high = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::High);
        assert!(
            finding(&high, "PB-D03").is_some(),
            "High halves the 500 threshold"
        );

        let young = daily_counter_fixture(DAY_MS - 1, counters.domains.clone(), Vec::new());
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &young, AssistantSensitivity::Normal),
                "PB-D03"
            )
            .is_none()
        );
        let missing = daily_counter_fixture(0, counters.domains.clone(), Vec::new());
        let mut missing = missing;
        missing.history_since_ms = None;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &missing, AssistantSensitivity::Normal),
                "PB-D03"
            )
            .is_none()
        );

        let allowed_status = adblock_status(
            vec![adblock_list(1, "security", true, NOW_U64, 0)],
            "@@||heavy.example^\n",
        );
        assert!(
            finding(
                &evaluate_daily_counter_fixture(
                    &allowed_status,
                    &counters,
                    AssistantSensitivity::Normal
                ),
                "PB-D03"
            )
            .is_none()
        );
    }

    #[test]
    fn t02_requires_exact_list_name_and_seven_day_history() {
        let mut status = adblock_status(vec![adblock_list(1, "security", true, NOW_U64, 0)], "");
        status.recent_queries = vec![adblock_query(
            "listed.example",
            "blocked",
            NOW_U64 - 1,
            None,
        )];
        let counters = daily_counter_fixture(
            8 * DAY_MS,
            vec![crate::assistant::daily_counters::DailyDomainCounter {
                domain: "listed.example".into(),
                total_7d: 4,
                blocked_24h: 1,
                listed_7d: 4,
            }],
            Vec::new(),
        );
        let evaluation =
            evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
        let card = finding(&evaluation, "PB-T02").expect("listed exact count fires");
        assert_eq!(fact_integer(card, "count"), Some(4));
        assert_eq!(fact_integer(card, "days"), Some(7));
        assert_eq!(fact_text(card, "list_name"), Some("List 1".into()));

        let mut boundary = counters.clone();
        boundary.domains[0].listed_7d = 1;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
                "PB-T02"
            )
            .is_some(),
            "exact one-listing boundary fires at Normal"
        );
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Low),
                "PB-T02"
            )
            .is_none(),
            "Low doubles the one-listing threshold"
        );
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::High),
                "PB-T02"
            )
            .is_some(),
            "High halves the threshold without dropping below one"
        );

        let young = daily_counter_fixture(6 * DAY_MS, counters.domains.clone(), Vec::new());
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &young, AssistantSensitivity::Normal),
                "PB-T02"
            )
            .is_none()
        );
        let mut no_list = status.clone();
        no_list.recent_queries[0].list_id = None;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&no_list, &counters, AssistantSensitivity::Normal),
                "PB-T02"
            )
            .is_none()
        );
        let mut allowed_status = adblock_status(
            vec![adblock_list(1, "security", true, NOW_U64, 0)],
            "@@||listed.example^
",
        );
        allowed_status.recent_queries = status.recent_queries.clone();
        assert!(
            finding(
                &evaluate_daily_counter_fixture(
                    &allowed_status,
                    &counters,
                    AssistantSensitivity::Normal
                ),
                "PB-T02"
            )
            .is_none(),
            "an exact user adblock allow rule suppresses T02"
        );
    }

    #[test]
    fn t01_and_t10_use_direction_specific_exact_daily_counters() {
        let status = adblock_status(Vec::new(), "");
        let counters = daily_counter_fixture(
            8 * DAY_MS,
            Vec::new(),
            vec![
                crate::assistant::daily_counters::DailyThreatCounter {
                    direction: "out".into(),
                    kind: "ip".into(),
                    list_name: "Threat List".into(),
                    subject: "browser".into(),
                    target: "192.0.2.8".into(),
                    count_24h: 1,
                    count_7d: 1,
                },
                crate::assistant::daily_counters::DailyThreatCounter {
                    direction: "in".into(),
                    kind: "ip".into(),
                    list_name: "Threat List".into(),
                    subject: String::new(),
                    target: "198.51.100.8".into(),
                    count_24h: 3,
                    count_7d: 3,
                },
            ],
        );
        let evaluation =
            evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
        let outbound = finding(&evaluation, "PB-T01").expect("positive outbound evidence fires");
        assert_eq!(fact_text(outbound, "ip"), Some("192.0.2.8".into()));
        assert_eq!(fact_text(outbound, "list_name"), Some("Threat List".into()));
        let inbound = finding(&evaluation, "PB-T10").expect("three inbound attempts fire");
        assert_eq!(fact_integer(inbound, "count"), Some(3));
        assert_eq!(fact_integer(inbound, "hours"), Some(24));

        let low = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Low);
        assert!(
            finding(&low, "PB-T01").is_none() && finding(&low, "PB-T10").is_none(),
            "Low doubles the outbound and inbound count thresholds"
        );
        let high = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::High);
        assert!(
            finding(&high, "PB-T01").is_some() && finding(&high, "PB-T10").is_some(),
            "High halves the outbound and inbound count thresholds"
        );
        let mut below = counters.clone();
        below.threats[1].count_24h = 2;
        assert!(
            finding(
                &evaluate_daily_counter_fixture(&status, &below, AssistantSensitivity::Normal),
                "PB-T10"
            )
            .is_none(),
            "two inbound attempts are below the exact three-attempt boundary"
        );
    }

    #[test]
    fn t01_unscoped_exact_firewall_allow_suppresses_but_scoped_rules_do_not() {
        let status = adblock_status(Vec::new(), "");
        let counters = daily_counter_fixture(
            8 * DAY_MS,
            Vec::new(),
            vec![crate::assistant::daily_counters::DailyThreatCounter {
                direction: "out".into(),
                kind: "ip".into(),
                list_name: "Threat List".into(),
                subject: "browser".into(),
                target: "192.0.2.8".into(),
                count_24h: 1,
                count_7d: 1,
            }],
        );
        let exact_unscoped = firewall_status_with_rules(vec![FirewallRule {
            id: "allow-exact".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.8".into()),
            ..FirewallRule::default()
        }]);
        let evaluation = evaluate_daily_counter_fixture_with_firewall(
            &status,
            &counters,
            AssistantSensitivity::Normal,
            Some(&exact_unscoped),
        );
        assert!(finding(&evaluation, "PB-T01").is_none());

        let port_scoped = firewall_status_with_rules(vec![FirewallRule {
            id: "allow-exact-port".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.8".into()),
            remote_port: Some(443),
            ..FirewallRule::default()
        }]);
        let evaluation = evaluate_daily_counter_fixture_with_firewall(
            &status,
            &counters,
            AssistantSensitivity::Normal,
            Some(&port_scoped),
        );
        assert!(
            finding(&evaluation, "PB-T01").is_some(),
            "the owner-shaped counters have no port column, so scoped allows cannot suppress"
        );
    }

    fn catalog_port_batch(
        port: u16,
        protocols: &str,
        cleartext: bool,
    ) -> crate::assistant::facts::CatalogPortMetadataBatch {
        let mut rows = BTreeMap::new();
        rows.insert(
            port,
            crate::catalog::CatalogPortMetadata {
                port,
                protocols: protocols.into(),
                purpose: "test-service".into(),
                cleartext,
                usually_internal: false,
                note: "fixture".into(),
                source_type: "fixture".into(),
                source_ref: "fixture".into(),
            },
        );
        crate::assistant::facts::CatalogPortMetadataBatch {
            rows,
            omitted_port_count: 0,
        }
    }

    fn evaluate_scorecard_catalog(
        item: &ScoredItem,
        catalog: Option<&crate::assistant::facts::CatalogPortMetadataBatch>,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let items = std::slice::from_ref(item);
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(items),
                catalog_port_metadata: catalog,
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_snapshot(&snapshot)
    }

    #[test]
    fn t09_plaintext_positive_exact_negatives_updater_local_and_missing_catalog() {
        let catalog = catalog_port_batch(80, "tcp", true);
        let item = active_scorecard_item(80);
        let evaluation = evaluate_scorecard_catalog(&item, Some(&catalog));
        let card = finding(&evaluation, "PB-T09").expect("cleartext external catalog row fires");
        assert_eq!(card.severity, Severity::Medium);
        assert_eq!(fact_text(card, "app"), Some("Risky App".into()));
        assert_eq!(fact_text(card, "destination"), Some("bad.example".into()));
        assert_eq!(fact_integer(card, "port"), Some(80));
        assert_eq!(
            fact_text(card, "catalog_service_name"),
            Some("test-service".into())
        );

        let encrypted = catalog_port_batch(80, "tcp", false);
        assert!(
            finding(
                &evaluate_scorecard_catalog(&item, Some(&encrypted)),
                "PB-T09"
            )
            .is_none(),
            "the port alone is not plaintext evidence"
        );
        let no_row = crate::assistant::facts::CatalogPortMetadataBatch::default();
        assert!(
            finding(&evaluate_scorecard_catalog(&item, Some(&no_row)), "PB-T09").is_none(),
            "no catalog row means no firing"
        );
        let udp_only = catalog_port_batch(80, "udp", true);
        assert!(
            finding(
                &evaluate_scorecard_catalog(&item, Some(&udp_only)),
                "PB-T09"
            )
            .is_none(),
            "the curated row must cover the observed transport"
        );
        assert!(
            finding(&evaluate_scorecard_catalog(&item, None), "PB-T09").is_none(),
            "missing catalog facts make the evaluator unavailable rather than guessed"
        );
        let mut unknown_transport = active_scorecard_item(80);
        unknown_transport.proto.clear();
        assert!(
            finding(
                &evaluate_scorecard_catalog(&unknown_transport, Some(&catalog)),
                "PB-T09"
            )
            .is_none(),
            "an empty observed transport is not exact transport evidence"
        );

        let mut local = active_scorecard_item(80);
        local.is_local = true;
        assert!(
            finding(
                &evaluate_scorecard_catalog(&local, Some(&catalog)),
                "PB-T09"
            )
            .is_none(),
            "the existing local/private/loopback classification suppresses local destinations"
        );
        let mut private_ip = active_scorecard_item(80);
        private_ip.remote_ip = "192.168.1.20".into();
        assert!(
            finding(
                &evaluate_scorecard_catalog(&private_ip, Some(&catalog)),
                "PB-T09"
            )
            .is_none(),
            "a directly classified private remote address is not external plaintext evidence"
        );

        for (category, background) in [("update", ""), ("", "updater")] {
            let mut updater = active_scorecard_item(80);
            updater.catalog_category = category.into();
            updater.catalog_background_class = background.into();
            assert!(
                finding(
                    &evaluate_scorecard_catalog(&updater, Some(&catalog)),
                    "PB-T09"
                )
                .is_none(),
                "exact updater catalog classes implement the updater exclusion"
            );
        }

        for sensitivity in [
            AssistantSensitivity::Low,
            AssistantSensitivity::Normal,
            AssistantSensitivity::High,
        ] {
            let evaluation = evaluate_threats_dns_network_tls(
                &collect_facts(
                    FactCollectorInput {
                        scorecard_items: Some(std::slice::from_ref(&item)),
                        catalog_port_metadata: Some(&catalog),
                        ..FactCollectorInput::default()
                    },
                    UnixMillis(NOW),
                ),
                ThreatsDnsNetworkTlsContext {
                    sensitivity,
                    ..ThreatsDnsNetworkTlsContext::default()
                },
            );
            assert!(
                finding(&evaluation, "PB-T09").is_some(),
                "T09 has no numeric detection threshold to scale"
            );
        }
    }

    fn evaluate_score_history_fixture(
        item: &ScoredItem,
        feedback: Option<&std::collections::HashMap<String, ScorecardFeedbackDecision>>,
        marks: Option<&[ScorecardMark]>,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                scorecard_items: Some(std::slice::from_ref(item)),
                scorecard_feedback: feedback,
                scorecard_marks: marks,
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    fn t12_item(history_day: i64, previous_band: ScoreBand, current_band: ScoreBand) -> ScoredItem {
        let mut item = scored_item(current_band, -1, Vec::new());
        item.history = vec![ScoreHistoryPoint {
            day: history_day,
            score: 20,
            band: previous_band,
        }];
        item
    }

    #[test]
    fn t12_score_worse_positive_band_direction_age_boundary_and_sensitivity() {
        let feedback = std::collections::HashMap::new();
        let marks = Vec::new();
        let item = t12_item(98, ScoreBand::Low, ScoreBand::Review);
        let evaluation = evaluate_score_history_fixture(
            &item,
            Some(&feedback),
            Some(&marks),
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-T12").expect("low-to-review worsening fires");
        assert_eq!(card.severity, Severity::Low);
        assert_eq!(fact_integer(card, "old_score"), Some(20));
        assert_eq!(fact_integer(card, "new_score"), Some(70));
        assert_eq!(fact_text(card, "previous_band"), Some("low".into()));
        assert_eq!(fact_text(card, "new_band"), Some("review".into()));
        assert_eq!(
            fact_integer(card, "previous_ts_ms"),
            Some(98 * DAY_MS),
            "the exposed timestamp is the honest UTC-day start representation"
        );

        let flat = t12_item(98, ScoreBand::Review, ScoreBand::Review);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &flat,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none()
        );
        let improved = t12_item(98, ScoreBand::HighAttention, ScoreBand::Review);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &improved,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "improving bands do not fire"
        );
        let too_new = t12_item(99, ScoreBand::Low, ScoreBand::Review);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &too_new,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "UTC-day-end proof keeps a less-than-24-hour entry unavailable"
        );

        let low_boundary = t12_item(98, ScoreBand::Low, ScoreBand::Review);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &low_boundary,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Low
                ),
                "PB-T12"
            )
            .is_none(),
            "Low doubles the minimum entry age"
        );
        let low_old_enough = t12_item(97, ScoreBand::Low, ScoreBand::Review);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &low_old_enough,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Low
                ),
                "PB-T12"
            )
            .is_some()
        );
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &item,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::High
                ),
                "PB-T12"
            )
            .is_some(),
            "High halves the minimum entry age and this row is far outside it"
        );

        let no_history = scored_item(ScoreBand::Review, -1, Vec::new());
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &no_history,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "missing score history does not invent a previous band"
        );
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &item,
                    None,
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "missing feedback timestamps make the suppression fact unavailable"
        );

        let mut acknowledged_without_timestamp = t12_item(98, ScoreBand::Low, ScoreBand::Review);
        acknowledged_without_timestamp.decision = 0;
        acknowledged_without_timestamp.decision_source = Some(ScorecardFeedbackSource::Item);
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &acknowledged_without_timestamp,
                    Some(&feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "an effective looks-fine state without an exact timestamp is not treated as unacknowledged"
        );
    }

    #[test]
    fn t12_looks_fine_after_history_entry_suppresses_item_and_scoped_marks() {
        let empty_feedback = std::collections::HashMap::new();
        let empty_marks = Vec::new();
        let mut item = t12_item(98, ScoreBand::Low, ScoreBand::Review);
        item.decision = 0;
        item.decision_source = Some(ScorecardFeedbackSource::Item);
        let mut feedback = std::collections::HashMap::new();
        feedback.insert(
            item.item_key.clone(),
            ScorecardFeedbackDecision {
                label: 0,
                ts: 98 * 86_400 + 3_600,
            },
        );
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &item,
                    Some(&feedback),
                    Some(&empty_marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "a looks-fine item decision inside the UTC history day is conservatively treated as potentially after the imprecise entry"
        );

        feedback.insert(
            item.item_key.clone(),
            ScorecardFeedbackDecision {
                label: 0,
                ts: 98 * 86_400 - 1,
            },
        );
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &item,
                    Some(&feedback),
                    Some(&empty_marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_some(),
            "a looks-fine decision before the history day does not acknowledge the later worsening"
        );

        let mut scoped = t12_item(98, ScoreBand::Low, ScoreBand::Review);
        scoped.decision = 0;
        scoped.decision_source = Some(ScorecardFeedbackSource::App);
        let marks = vec![ScorecardMark {
            scope: ScorecardMarkScope::App,
            key: scoped.app_key.clone(),
            decision: 0,
            expires_at: None,
            created_at: 98 * 86_400 + 60,
        }];
        assert!(
            finding(
                &evaluate_score_history_fixture(
                    &scoped,
                    Some(&empty_feedback),
                    Some(&marks),
                    AssistantSensitivity::Normal
                ),
                "PB-T12"
            )
            .is_none(),
            "an active scoped looks-fine mark uses its exact stored creation timestamp"
        );
    }

    fn dt27b_live_row(
        key: &str,
        app_key: &str,
        destination: &str,
        port: u16,
        start_time_unix_ms: Option<i64>,
    ) -> LiveConnectionReviewRow {
        LiveConnectionReviewRow {
            connection_key: key.into(),
            app_key: app_key.into(),
            app: "Risky App".into(),
            exe: "/opt/risky".into(),
            proto: "tcp".into(),
            destination: destination.into(),
            port,
            exact_start_time_unix_ms: start_time_unix_ms,
        }
    }

    fn dt27b_evaluate(
        live: &LiveConnectionReviewBatch,
        history: &NetworkHistorySnapshot,
        dns_cache_ips: &BTreeSet<String>,
        network_inventory: Option<&NetworkInventory>,
        firewall_status: Option<&FirewallDaemonStatus>,
        scorecard_items: Option<&[ScoredItem]>,
        sensitivity: AssistantSensitivity,
    ) -> ThreatsDnsNetworkTlsEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status,
                scorecard_items,
                network_inventory,
                network_history: Some(history),
                live_connections: Some(live),
                dns_cache_ips: Some(dns_cache_ips),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_threats_dns_network_tls(
            &snapshot,
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        )
    }

    fn dt27b_empty_eval_inputs() -> (
        LiveConnectionReviewBatch,
        NetworkHistorySnapshot,
        BTreeSet<String>,
    ) {
        (
            LiveConnectionReviewBatch::default(),
            NetworkHistorySnapshot::default(),
            BTreeSet::new(),
        )
    }

    #[test]
    fn dt27b_k01_exact_start_boundary_unknown_start_exclusion_and_sensitivity() {
        let threshold = LONG_OPEN_CONNECTION_THRESHOLD_MS;
        let live = LiveConnectionReviewBatch {
            connections: vec![dt27b_live_row(
                "conn-long",
                "risky.app",
                "192.0.2.10",
                443,
                Some(NOW - threshold),
            )],
            omitted_connection_count: 0,
        };
        let (_, history, dns) = dt27b_empty_eval_inputs();
        let normal_items = [active_scorecard_item(443)];
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            None,
            None,
            Some(&normal_items),
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-K01").expect("exact 24-hour boundary fires");
        assert_eq!(fact_text(card, "app"), Some("Risky App".into()));
        assert_eq!(fact_text(card, "destination"), Some("192.0.2.10".into()));
        assert_eq!(fact_integer(card, "duration"), Some(threshold));

        let below = LiveConnectionReviewBatch {
            connections: vec![dt27b_live_row(
                "conn-short",
                "risky.app",
                "192.0.2.10",
                443,
                Some(NOW - threshold + 1),
            )],
            omitted_connection_count: 0,
        };
        assert!(
            finding(
                &dt27b_evaluate(
                    &below,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&normal_items),
                    AssistantSensitivity::Normal
                ),
                "PB-K01"
            )
            .is_none(),
            "one millisecond below the boundary does not fire"
        );

        let unknown = LiveConnectionReviewBatch {
            connections: vec![dt27b_live_row(
                "conn-unknown",
                "risky.app",
                "192.0.2.10",
                443,
                None,
            )],
            omitted_connection_count: 0,
        };
        assert!(
            finding(
                &dt27b_evaluate(
                    &unknown,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&normal_items),
                    AssistantSensitivity::Normal
                ),
                "PB-K01"
            )
            .is_none(),
            "unknown exact socket start time is unavailable rather than guessed"
        );

        let mut always_on = active_scorecard_item(443);
        always_on.catalog_background_class = "always-on".into();
        let items = [always_on];
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&items),
                    AssistantSensitivity::Normal
                ),
                "PB-K01"
            )
            .is_none(),
            "verified catalog always-on applications are excluded"
        );

        let truncated_items = vec![
            active_scorecard_item(443);
            crate::assistant::facts::MAX_COLLECTED_SCORECARD_ITEMS + 1
        ];
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&truncated_items),
                    AssistantSensitivity::Normal
                ),
                "PB-K01"
            )
            .is_none(),
            "truncated scorecard metadata cannot verify the always-on exclusion"
        );

        let half_elapsed = LiveConnectionReviewBatch {
            connections: vec![dt27b_live_row(
                "conn-half",
                "risky.app",
                "192.0.2.10",
                443,
                Some(NOW - threshold / 2),
            )],
            omitted_connection_count: 0,
        };
        assert!(
            finding(
                &dt27b_evaluate(
                    &half_elapsed,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&normal_items),
                    AssistantSensitivity::High
                ),
                "PB-K01"
            )
            .is_some(),
            "High halves the duration threshold"
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    None,
                    None,
                    Some(&normal_items),
                    AssistantSensitivity::Low
                ),
                "PB-K01"
            )
            .is_none(),
            "Low doubles the duration threshold"
        );
    }

    #[test]
    fn dt27b_k02_parallel_count_boundary_truncation_and_sensitivity() {
        let rows = (0..100)
            .map(|index| {
                dt27b_live_row(
                    &format!("conn-{index}"),
                    "risky.app",
                    "192.0.2.10",
                    443,
                    None,
                )
            })
            .collect::<Vec<_>>();
        let live = LiveConnectionReviewBatch {
            connections: rows,
            omitted_connection_count: 0,
        };
        let (_, history, dns) = dt27b_empty_eval_inputs();
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            None,
            None,
            None,
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-K02").expect("exact 100-connection boundary fires");
        assert_eq!(fact_integer(card, "count"), Some(100));
        assert_eq!(fact_text(card, "destination"), Some("192.0.2.10".into()));

        let mut below = live.clone();
        below.connections.pop();
        assert!(
            finding(
                &dt27b_evaluate(
                    &below,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-K02"
            )
            .is_none(),
            "99 rows do not fire the Normal threshold"
        );

        let mut truncated = live.clone();
        truncated.omitted_connection_count = 1;
        assert!(
            finding(
                &dt27b_evaluate(
                    &truncated,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-K02"
            )
            .is_none(),
            "an incomplete connection-table projection cannot prove an exact count"
        );

        let rows_150 = (0..150)
            .map(|index| {
                dt27b_live_row(
                    &format!("conn-low-{index}"),
                    "risky.app",
                    "192.0.2.10",
                    443,
                    None,
                )
            })
            .collect::<Vec<_>>();
        let live_150 = LiveConnectionReviewBatch {
            connections: rows_150,
            omitted_connection_count: 0,
        };
        assert!(
            finding(
                &dt27b_evaluate(
                    &live_150,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Low
                ),
                "PB-K02"
            )
            .is_none(),
            "Low doubles the count threshold"
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live_150,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-K02"
            )
            .is_some(),
            "High halves the count threshold"
        );
    }

    fn dt27b_country_fixture(
        app_first_seen_ms: i64,
        history_since_ms: i64,
        country_first_seen_ms: i64,
    ) -> NetworkHistorySnapshot {
        let mut history = NetworkHistorySnapshot {
            history_since_ms: Some(history_since_ms),
            ..NetworkHistorySnapshot::default()
        };
        history.apps.insert(
            "risky.app".into(),
            NetworkHistoryApp {
                app_key: "risky.app".into(),
                first_seen_ms: app_first_seen_ms,
                last_seen_ms: NOW,
                days_seen: 8,
                exe_mtime_ms: None,
            },
        );
        history.countries.insert(
            "NL".into(),
            NetworkHistoryCountry {
                country: "NL".into(),
                first_seen_ms: country_first_seen_ms,
                last_seen_ms: NOW,
            },
        );
        history
            .active_connections
            .push(NetworkHistoryActiveConnection {
                connection_key: "conn-nl".into(),
                first_observed_ms: NOW - 1_000,
                app_key: "risky.app".into(),
                exe_path: "/opt/risky".into(),
                proto: "tcp".into(),
                remote_ip: "192.0.2.44".into(),
                remote_port: 443,
                country: "NL".into(),
            });
        history
    }

    #[test]
    fn dt27b_k03_first_country_history_boundary_and_old_country_not_when() {
        let (live, _, dns) = dt27b_empty_eval_inputs();
        let first_observed = NOW - 1_000;
        let history = dt27b_country_fixture(
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            first_observed,
        );
        let item = active_scorecard_item(443);
        let items = [item];
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            None,
            None,
            Some(&items),
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-K03").expect("first observed country fires");
        assert_eq!(fact_text(card, "country"), Some("NL".into()));
        assert_eq!(fact_text(card, "app"), Some("Risky App".into()));

        let already_seen = dt27b_country_fixture(
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            first_observed - 1,
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &already_seen,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-K03"
            )
            .is_none(),
            "an older country-history row proves the country is not new"
        );

        let young_store = dt27b_country_fixture(
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            NOW - NETWORK_HISTORY_MIN_AGE_MS + 1,
            first_observed,
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &young_store,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-K03"
            )
            .is_none(),
            "one millisecond insufficient Store B history does not fire"
        );

        let young_app = dt27b_country_fixture(
            NOW - NETWORK_HISTORY_MIN_AGE_MS + 1,
            NOW - NETWORK_HISTORY_MIN_AGE_MS,
            first_observed,
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &young_app,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-K03"
            )
            .is_none(),
            "the approved card requires at least seven days of app history"
        );
    }

    #[test]
    fn dt27b_k04_high_only_dns_cache_absence_and_cache_hit_not_when() {
        let rows = (0..5)
            .map(|index| {
                dt27b_live_row(
                    &format!("conn-nameless-{index}"),
                    "risky.app",
                    &format!("192.0.2.{index}"),
                    443,
                    None,
                )
            })
            .collect::<Vec<_>>();
        let live = LiveConnectionReviewBatch {
            connections: rows,
            omitted_connection_count: 0,
        };
        let (_, history, dns) = dt27b_empty_eval_inputs();
        for sensitivity in [AssistantSensitivity::Low, AssistantSensitivity::Normal] {
            assert!(
                finding(
                    &dt27b_evaluate(&live, &history, &dns, None, None, None, sensitivity),
                    "PB-K04"
                )
                .is_none(),
                "K04 is High-sensitivity-only"
            );
        }
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            None,
            None,
            None,
            AssistantSensitivity::High,
        );
        let card = finding(&evaluation, "PB-K04").expect("five cache-absent destinations fire");
        assert_eq!(fact_integer(card, "count"), Some(5));

        let mut two_rows = live.clone();
        two_rows.connections.truncate(2);
        assert!(
            finding(
                &dt27b_evaluate(
                    &two_rows,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-K04"
            )
            .is_some(),
            "High halves the centralized distinct-destination threshold"
        );

        let mut truncated_live = live.clone();
        truncated_live.omitted_connection_count = 1;
        assert!(
            finding(
                &dt27b_evaluate(
                    &truncated_live,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-K04"
            )
            .is_none(),
            "an incomplete live-connection projection cannot prove distinct cache absence"
        );

        let truncated_dns = (0..=crate::assistant::facts::MAX_COLLECTED_DNS_CACHE_IPS)
            .map(|index| format!("192.0.{}.{}", index / 256, index % 256))
            .collect::<BTreeSet<_>>();
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &truncated_dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-K04"
            )
            .is_none(),
            "a truncated DNS-cache projection cannot prove cache absence"
        );

        let mut mostly_named = BTreeSet::new();
        for index in 1..5 {
            mostly_named.insert(format!("192.0.2.{index}"));
        }
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &mostly_named,
                    None,
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-K04"
            )
            .is_none(),
            "reverse-cache entries are positive recorded-name evidence"
        );
    }

    fn dt27b_transition(
        previous_ip: &str,
        current_ip: &str,
        previous_ports: &[u16],
        current_ports: &[u16],
    ) -> NetworkHistoryDeviceTransition {
        NetworkHistoryDeviceTransition {
            mac: "aa:bb:cc:00:00:01".into(),
            previous_ip: previous_ip.into(),
            current_ip: current_ip.into(),
            previous_ports: previous_ports.to_vec(),
            current_ports: current_ports.to_vec(),
            observed_ms: NOW,
        }
    }

    fn dt27b_history_with_transition(
        transition: NetworkHistoryDeviceTransition,
    ) -> NetworkHistorySnapshot {
        let mut history = NetworkHistorySnapshot::default();
        history
            .device_transitions
            .insert(transition.mac.clone(), transition);
        history
    }

    #[test]
    fn dt27b_n26_added_port_fires_and_unchanged_or_missing_transition_does_not() {
        let (live, _, dns) = dt27b_empty_eval_inputs();
        let history = dt27b_history_with_transition(dt27b_transition(
            "192.168.1.20",
            "192.168.1.20",
            &[80],
            &[80, 443],
        ));
        let mut device =
            network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.20");
        device.open_ports = vec![80, 443];
        let inventory = inventory(vec![device]);
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            Some(&inventory),
            None,
            None,
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-N26").expect("newly open port fires");
        assert_eq!(fact_integer(card, "port"), Some(443));
        assert_eq!(fact_text(card, "service"), Some("https".into()));

        let unchanged = dt27b_history_with_transition(dt27b_transition(
            "192.168.1.20",
            "192.168.1.20",
            &[80, 443],
            &[80, 443],
        ));
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &unchanged,
                    &dns,
                    Some(&inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N26"
            )
            .is_none(),
            "no added port means no N26 finding"
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &NetworkHistorySnapshot::default(),
                    &dns,
                    Some(&inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N26"
            )
            .is_none(),
            "no earlier transition record is unavailable evidence, not a finding"
        );
    }

    #[test]
    fn dt27b_n27_device_ip_change_stale_rule_and_negative_fixtures() {
        let (live, _, dns) = dt27b_empty_eval_inputs();
        let history = dt27b_history_with_transition(dt27b_transition(
            "192.168.1.20",
            "192.168.1.30",
            &[80],
            &[80],
        ));
        let device = network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.30");
        let inventory = inventory(vec![device]);
        let stale_rule = ForwardedDeviceRule {
            id: "forward-old".into(),
            label: "Old console rule".into(),
            device_ips: vec!["192.168.1.20".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Ip,
            direction: snm_core::ForwardedDeviceRuleDirection::Both,
            enabled: true,
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            ..ForwardedDeviceRule::default()
        };
        let status = forwarded_status(vec![stale_rule]);
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            Some(&inventory),
            Some(&status),
            None,
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-N27").expect("stale device-address rule fires");
        assert_eq!(fact_text(card, "old_ip"), Some("192.168.1.20".into()));
        assert_eq!(fact_text(card, "new_ip"), Some("192.168.1.30".into()));
        assert_eq!(fact_text(card, "rule"), Some("Old console rule".into()));
        assert_eq!(fact_text(card, "address"), Some("192.168.1.30".into()));

        let no_rule_status = forwarded_status(Vec::new());
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&inventory),
                    Some(&no_rule_status),
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N27"
            )
            .is_none(),
            "no stale rule means no N27 finding"
        );
        let new_only_rule = ForwardedDeviceRule {
            id: "forward-new".into(),
            device_ips: vec!["192.168.1.30".into()],
            enabled: true,
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            ..ForwardedDeviceRule::default()
        };
        let new_only_status = forwarded_status(vec![new_only_rule]);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&inventory),
                    Some(&new_only_status),
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N27"
            )
            .is_none(),
            "a rule naming only the new address does not fire"
        );

        let mac_snapshot_rule = ForwardedDeviceRule {
            id: "forward-mac".into(),
            device_mac: Some("aa:bb:cc:00:00:01".into()),
            device_ips: vec!["192.168.1.20".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Mac,
            enabled: true,
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            ..ForwardedDeviceRule::default()
        };
        let mac_status = forwarded_status(vec![mac_snapshot_rule]);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&inventory),
                    Some(&mac_status),
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N27"
            )
            .is_none(),
            "a MAC-matched rule still applies after the address change and does not fire"
        );
    }

    #[test]
    fn dt27b_n28_unseen_device_boundary_current_inventory_and_sensitivity() {
        let (live, _, dns) = dt27b_empty_eval_inputs();
        let empty_inventory = inventory(Vec::new());
        let mut history = NetworkHistorySnapshot::default();
        history.devices.insert(
            "aa:bb:cc:00:00:01".into(),
            NetworkHistoryDevice {
                mac: "aa:bb:cc:00:00:01".into(),
                first_ip: "192.168.1.20".into(),
                last_ip: "192.168.1.20".into(),
                last_ports: "80".into(),
                first_seen_ms: NOW - 90 * DAY_MS,
                last_seen_ms: NOW - DEVICE_NOT_SEEN_THRESHOLD_MS,
            },
        );
        let evaluation = dt27b_evaluate(
            &live,
            &history,
            &dns,
            Some(&empty_inventory),
            None,
            None,
            AssistantSensitivity::Normal,
        );
        let card = finding(&evaluation, "PB-N28").expect("exact 30-day boundary fires");
        assert_eq!(fact_integer(card, "days"), Some(30));

        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    None,
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N28"
            )
            .is_none(),
            "missing current inventory is unavailable evidence rather than proof of absence"
        );

        let truncated_devices = (0..=crate::assistant::facts::MAX_COLLECTED_NETWORK_DEVICES)
            .map(|index| {
                let id = format!("mac:aa:bb:cc:01:{:02x}:{:02x}", index / 256, index % 256);
                network_device(&id, &id[4..], "192.168.1.30")
            })
            .collect::<Vec<_>>();
        let truncated_inventory = inventory(truncated_devices);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&truncated_inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N28"
            )
            .is_none(),
            "truncated current inventory cannot prove that the device is absent"
        );

        let capacity_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES)
            .map(|index| {
                let id = format!("mac:aa:bb:cc:02:{:02x}:{:02x}", index / 256, index % 256);
                network_device(&id, &id[4..], "192.168.1.40")
            })
            .collect::<Vec<_>>();
        let capacity_inventory = inventory(capacity_devices);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&capacity_inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N28"
            )
            .is_none(),
            "an inventory exactly at capacity may have omitted rows and cannot prove absence"
        );

        let mut too_recent = history.clone();
        too_recent
            .devices
            .values_mut()
            .for_each(|device| device.last_seen_ms += 1);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &too_recent,
                    &dns,
                    Some(&empty_inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N28"
            )
            .is_none(),
            "one millisecond below thirty days does not fire"
        );

        let device = network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.20");
        let current_inventory = inventory(vec![device]);
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&current_inventory),
                    None,
                    None,
                    AssistantSensitivity::Normal
                ),
                "PB-N28"
            )
            .is_none(),
            "current inventory is explicit evidence that the device is not silent"
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &history,
                    &dns,
                    Some(&empty_inventory),
                    None,
                    None,
                    AssistantSensitivity::Low
                ),
                "PB-N28"
            )
            .is_none(),
            "Low doubles the silent-device threshold"
        );
        assert!(
            finding(
                &dt27b_evaluate(
                    &live,
                    &too_recent,
                    &dns,
                    Some(&empty_inventory),
                    None,
                    None,
                    AssistantSensitivity::High
                ),
                "PB-N28"
            )
            .is_some(),
            "High halves the silent-device threshold"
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
                "PB-T04", "PB-D04", "PB-D05", "PB-D08", "PB-L01", "PB-L02", "PB-L03",
            ]
        );
        assert_eq!(deferred.len(), 7);
        assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
    }
}
