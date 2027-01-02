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
#[path = "../../../../tests/unit/snm-app/assistant/threats_dns_network_tls.rs"]
mod tests;
