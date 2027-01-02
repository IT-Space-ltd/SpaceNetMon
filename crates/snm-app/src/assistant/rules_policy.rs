use super::facts::{FactKey, FactMap, FactSnapshot, FactValue, UnixMillis, format_unix_ms_minutes};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::playbooks::{PlaybookReference, playbook_reference_for_finding};
use super::review::ordered_findings;
use super::settings::AssistantSensitivity;
use super::store::{AssistantDismissal, DismissalScope};
use super::thresholds::{
    APP_STARTUP_GRACE_MS, BROAD_PORT_RANGE_THRESHOLD_PORTS, BROAD_REJECT_RULE_THRESHOLD_PORTS,
    BUSY_RULE_GROUP_THRESHOLD, DAEMON_UNREACHABLE_DURATION_MS,
    DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS, FIREWALL_OFF_DURATION_MS,
    FORWARDED_RULE_WITHOUT_NOTE_MIN_AGE_MS, INBOUND_ALLOW_MANY_PORTS_THRESHOLD,
    LARGE_FIREWALL_RULE_LIST_THRESHOLD_RULES, OLD_ONCE_RULE_MIN_AGE_MS, RULE_EXPIRY_WINDOW_MS,
    RULE_WITHOUT_NOTE_MIN_AGE_MS, RULES_WITHOUT_GROUP_THRESHOLD, SERVICE_CONNECT_STARTUP_GRACE_MS,
    UNUSED_FORWARDED_RULE_MIN_AGE_MS, UNUSED_RULE_MIN_AGE_MS, UNUSED_RULE_WITHOUT_HIT_MS,
    VERY_LONG_TEMPORARY_RULE_SECONDS, scale_direct, scale_inverse,
};
use ipnet::IpNet;
use snm_core::PortRange;
use std::collections::{BTreeMap, BTreeSet};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredPolicyCard {
    pub playbook_id: PlaybookReference,
    pub missing_facts: Vec<&'static str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RulesPolicyEvaluation {
    pub findings: Vec<Finding>,
    pub deferred_cards: Vec<DeferredPolicyCard>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RulesPolicyContext<'a> {
    pub prior_first_seen: Option<&'a BTreeMap<StableKey, UnixMillis>>,
    pub dismissals: Option<&'a [AssistantDismissal]>,
    /// Sensitivity scales the centralized detection thresholds. It changes
    /// evaluator firing only; facts, severity ordering, and card wording are
    /// unaffected.
    pub sensitivity: AssistantSensitivity,
}

pub fn deferred_rules_policy_cards() -> Vec<DeferredPolicyCard> {
    [(
        "PB-R16",
        &["verified high-risk port list for opened-service evaluation"][..],
    )]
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

pub fn evaluate_rules_policy(
    snapshot: &FactSnapshot,
    context: RulesPolicyContext<'_>,
) -> RulesPolicyEvaluation {
    let rules = collected_rules(snapshot);
    let groups = collected_rule_groups(snapshot);
    let input_policy = singleton_text(snapshot, "firewall", "input_policy").unwrap_or_default();
    let mode = singleton_text(snapshot, "firewall", "mode").unwrap_or_default();
    let firewall_enabled = singleton_bool(snapshot, "firewall", "enabled").unwrap_or(false);
    let firewall_active = singleton_bool(snapshot, "firewall", "active").unwrap_or(false);
    let forwarding_enabled =
        singleton_bool(snapshot, "firewall", "forwarding_enabled").unwrap_or(false);
    let forwarded_set_full =
        singleton_bool(snapshot, "firewall", "forwarding_top_talker_set_full").unwrap_or(false);
    let rule_inventory_complete =
        singleton_integer(snapshot, "firewall", "rule_rows_truncated") == Some(0);
    let forwarded_rule_inventory_complete =
        singleton_integer(snapshot, "firewall", "forwarded_rule_rows_truncated") == Some(0);
    let network_device_inventory_complete =
        singleton_integer(snapshot, "network", "device_rows_truncated") == Some(0);

    let mut findings = Vec::new();
    evaluate_unused_rules(
        &rules,
        snapshot.collected_at,
        firewall_enabled,
        firewall_active,
        context.sensitivity,
        &mut findings,
    );
    evaluate_duplicate_rules(&rules, snapshot.collected_at, &mut findings);
    evaluate_shadowed_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_allow_any_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_missing_rule_programs(&rules, snapshot.collected_at, &mut findings);
    evaluate_open_inbound_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_default_policy(input_policy, mode, snapshot.collected_at, &mut findings);
    evaluate_priority_conflicts(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_rules_without_notes(
        &rules,
        snapshot.collected_at,
        context.sensitivity,
        &mut findings,
    );
    evaluate_ungrouped_rules(
        &rules,
        snapshot.collected_at,
        groups.is_empty(),
        context.dismissals.is_some(),
        rule_inventory_complete,
        context.sensitivity,
        &mut findings,
    );
    evaluate_broad_port_rules(
        &rules,
        &groups,
        snapshot.collected_at,
        context.sensitivity,
        &mut findings,
    );
    evaluate_forwarded_devices_without_rules(
        snapshot,
        forwarding_enabled,
        forwarded_set_full,
        forwarded_rule_inventory_complete,
        network_device_inventory_complete,
        &mut findings,
    );
    evaluate_firewall_system_state_batch2(snapshot, context.sensitivity, &mut findings);
    evaluate_status_history_rules(snapshot, context.sensitivity, &mut findings);
    evaluate_host_rule_hygiene_batch2(
        &rules,
        snapshot.collected_at,
        context.sensitivity,
        &mut findings,
    );
    evaluate_rule_group_hygiene_batch2(
        snapshot,
        &rules,
        rule_inventory_complete,
        context.sensitivity,
        &mut findings,
    );
    evaluate_forwarded_rule_hygiene_batch2(snapshot, context.sensitivity, &mut findings);

    let mut unique = BTreeMap::new();
    for mut finding in findings {
        let stable_key = finding.stable_key();
        if let Some(prior) = context
            .prior_first_seen
            .and_then(|prior| prior.get(&stable_key))
        {
            finding.first_seen = *prior;
        }
        let persistently_dismissed = active_persistent_dismissal(
            &stable_key,
            snapshot.collected_at,
            context.dismissals.unwrap_or(&[]),
        );
        let suppressed = match finding.kind.as_str() {
            "PB-R06" => persistently_dismissed,
            "PB-R12" => groups.is_empty() && persistently_dismissed,
            _ => false,
        };
        if suppressed {
            continue;
        }
        unique.entry(stable_key).or_insert(finding);
    }

    RulesPolicyEvaluation {
        findings: ordered_findings(unique.into_values()),
        deferred_cards: deferred_rules_policy_cards(),
    }
}

fn active_persistent_dismissal(
    key: &StableKey,
    now: UnixMillis,
    dismissals: &[AssistantDismissal],
) -> bool {
    let now_seconds = now.0.div_euclid(1000);
    dismissals.iter().any(|dismissal| {
        dismissal.finding_key == *key
            && match dismissal.scope {
                DismissalScope::AlwaysForItem => true,
                DismissalScope::ThirtyDays => {
                    dismissal.until.is_some_and(|until| now_seconds < until)
                }
                DismissalScope::Once => false,
            }
    })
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
        Some(FactValue::DurationMs(value)) => Some((*value).min(i64::MAX as u64) as i64),
        _ => None,
    }
}

fn exact_text_list(snapshot: &FactSnapshot, key: &str) -> Vec<String> {
    match exact_value(snapshot, key) {
        Some(FactValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn exact_integer_list(snapshot: &FactSnapshot, key: &str) -> Vec<i64> {
    match exact_value(snapshot, key) {
        Some(FactValue::IntegerList(values)) => values.clone(),
        _ => Vec::new(),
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

fn optional_text(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.eq_ignore_ascii_case("any")).then(|| value.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CollectedRule {
    id: String,
    display: String,
    enabled: bool,
    action: String,
    direction: String,
    program: Option<String>,
    program_sha256: Option<String>,
    program_script: Option<String>,
    program_script_sha256: Option<String>,
    program_file_state: String,
    program_file_fixed_local: bool,
    remote_host: Option<String>,
    ports: Vec<PortRange>,
    covered_port_count: i64,
    protocol: Option<String>,
    user: Option<String>,
    interface: Option<String>,
    lifetime: String,
    lifetime_seconds: i64,
    priority: String,
    precedence_index: i64,
    group: String,
    note: String,
    created_unix_ms: i64,
    hit_count: i64,
    lifetime_hit_baseline: i64,
    last_hit_unix_ms: i64,
}

impl CollectedRule {
    fn has_application_limit(&self) -> bool {
        self.program.is_some()
            || self.program_sha256.is_some()
            || self.program_script.is_some()
            || self.program_script_sha256.is_some()
    }

    fn is_permanent(&self) -> bool {
        self.lifetime == "permanent"
    }

    fn is_temporary(&self) -> bool {
        !self.is_permanent()
    }
}

fn parse_port_ranges(values: &[String]) -> Vec<PortRange> {
    let mut ranges = Vec::new();
    for value in values {
        let parsed = if let Some((start, end)) = value.split_once('-') {
            start
                .trim()
                .parse::<u16>()
                .ok()
                .zip(end.trim().parse::<u16>().ok())
        } else {
            value.trim().parse::<u16>().ok().map(|port| (port, port))
        };
        if let Some((start, end)) = parsed
            && start <= end
        {
            ranges.push(PortRange { start, end });
        }
    }
    ranges
}

fn collected_rules(snapshot: &FactSnapshot) -> Vec<CollectedRule> {
    let mut rules = scoped_rows(snapshot, "firewall_rule")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            if id.is_empty() {
                return None;
            }
            let port_values = text_list_field(&fields, "remote_ports");
            let ports = parse_port_ranges(&port_values);
            Some(CollectedRule {
                display: text_field(&fields, "display").unwrap_or(&id).to_string(),
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                action: text_field(&fields, "action")
                    .unwrap_or_default()
                    .to_string(),
                direction: text_field(&fields, "direction")
                    .unwrap_or_default()
                    .to_string(),
                program: optional_text(text_field(&fields, "program").unwrap_or_default()),
                program_sha256: optional_text(
                    text_field(&fields, "program_sha256").unwrap_or_default(),
                ),
                program_script: optional_text(
                    text_field(&fields, "program_script").unwrap_or_default(),
                ),
                program_script_sha256: optional_text(
                    text_field(&fields, "program_script_sha256").unwrap_or_default(),
                ),
                program_file_state: text_field(&fields, "program_file_state")
                    .unwrap_or("unknown")
                    .to_string(),
                program_file_fixed_local: bool_field(&fields, "program_file_fixed_local")
                    .unwrap_or(false),
                remote_host: optional_text(text_field(&fields, "remote_host").unwrap_or_default()),
                ports,
                covered_port_count: integer_field(&fields, "remote_port_covered_count")
                    .unwrap_or(0),
                protocol: optional_text(text_field(&fields, "protocol").unwrap_or_default())
                    .map(|value| value.to_ascii_lowercase()),
                user: optional_text(text_field(&fields, "user").unwrap_or_default()),
                interface: optional_text(text_field(&fields, "interface").unwrap_or_default()),
                lifetime: text_field(&fields, "lifetime")
                    .unwrap_or_default()
                    .to_string(),
                lifetime_seconds: integer_field(&fields, "lifetime_seconds").unwrap_or(0),
                priority: text_field(&fields, "priority")
                    .unwrap_or("normal")
                    .to_string(),
                precedence_index: integer_field(&fields, "precedence_index").unwrap_or(i64::MAX),
                group: text_field(&fields, "group").unwrap_or_default().to_string(),
                note: text_field(&fields, "note").unwrap_or_default().to_string(),
                created_unix_ms: integer_field(&fields, "created").unwrap_or(0),
                hit_count: integer_field(&fields, "hit_count").unwrap_or(0),
                lifetime_hit_baseline: integer_field(&fields, "lifetime_hit_baseline").unwrap_or(0),
                last_hit_unix_ms: integer_field(&fields, "last_hit").unwrap_or(0),
                id,
            })
        })
        .collect::<Vec<_>>();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    rules
}

fn collected_rule_groups(snapshot: &FactSnapshot) -> BTreeMap<String, bool> {
    scoped_rows(snapshot, "rule_group")
        .into_values()
        .filter_map(|fields| {
            let name = text_field(&fields, "name")?.to_string();
            let enabled = bool_field(&fields, "enabled").unwrap_or(true);
            (!name.is_empty()).then_some((name, enabled))
        })
        .collect()
}

fn effectively_enabled(rule: &CollectedRule, groups: &BTreeMap<String, bool>) -> bool {
    rule.enabled && (rule.group.is_empty() || groups.get(&rule.group).copied().unwrap_or(true))
}

fn rule_fact_map(rule: &CollectedRule) -> FactMap {
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "rule_name",
        FactValue::Text(rule.display.clone()),
    );
    put_fact(&mut facts, "rule_id", FactValue::Text(rule.id.clone()));
    put_fact(&mut facts, "enabled", FactValue::Boolean(rule.enabled));
    put_fact(&mut facts, "action", FactValue::Text(rule.action.clone()));
    put_fact(
        &mut facts,
        "direction",
        FactValue::Text(rule.direction.clone()),
    );
    if let Some(program) = rule.program.as_ref() {
        put_fact(&mut facts, "program", FactValue::Text(program.clone()));
    }
    if let Some(program_script) = rule.program_script.as_ref() {
        put_fact(
            &mut facts,
            "program_script",
            FactValue::Text(program_script.clone()),
        );
    }
    facts
}

fn evaluate_unused_rules(
    rules: &[CollectedRule],
    now: UnixMillis,
    firewall_enabled: bool,
    firewall_active: bool,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_unused_rule_min_age_ms = scale_direct(UNUSED_RULE_MIN_AGE_MS, sensitivity);
    let scaled_unused_rule_without_hit_ms = scale_direct(UNUSED_RULE_WITHOUT_HIT_MS, sensitivity);
    for rule in rules.iter().filter(|rule| rule.is_permanent()) {
        let age_ms = now.0.saturating_sub(rule.created_unix_ms);
        if age_ms < scaled_unused_rule_min_age_ms {
            continue;
        }
        let without_hit_ms = if rule.last_hit_unix_ms <= 0 {
            age_ms
        } else {
            now.0.saturating_sub(rule.last_hit_unix_ms)
        };
        if without_hit_ms < scaled_unused_rule_without_hit_ms {
            continue;
        }
        let mut facts = rule_fact_map(rule);
        put_fact(
            &mut facts,
            "days",
            FactValue::Integer(without_hit_ms / DAY_MS),
        );
        put_fact(&mut facts, "hit_count", FactValue::Integer(rule.hit_count));
        put_fact(
            &mut facts,
            "firewall_enabled",
            FactValue::Boolean(firewall_enabled),
        );
        put_fact(
            &mut facts,
            "firewall_active",
            FactValue::Boolean(firewall_active),
        );
        put_fact(
            &mut facts,
            "firewall_off_history_available",
            FactValue::Boolean(false),
        );
        if let Some(finding) = make_finding(
            "PB-R01",
            Severity::Low,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn canonical_ranges(ranges: &[PortRange]) -> Vec<(u16, u16)> {
    let mut sorted = ranges
        .iter()
        .filter(|range| range.start <= range.end)
        .map(|range| (range.start, range.end))
        .collect::<Vec<_>>();
    sorted.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in sorted {
        if let Some((_, last_end)) = merged.last_mut()
            && u32::from(start) <= u32::from(*last_end) + 1
        {
            *last_end = (*last_end).max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn same_duplicate_scope(left: &CollectedRule, right: &CollectedRule) -> bool {
    left.action == right.action
        && left.direction == right.direction
        && left.program == right.program
        && left.program_sha256 == right.program_sha256
        && left.program_script == right.program_script
        && left.program_script_sha256 == right.program_script_sha256
        && normalized_host(left.remote_host.as_deref())
            == normalized_host(right.remote_host.as_deref())
        && canonical_ranges(&left.ports) == canonical_ranges(&right.ports)
        && left.protocol == right.protocol
        && left.user == right.user
        && left.interface == right.interface
}

fn evaluate_duplicate_rules(rules: &[CollectedRule], now: UnixMillis, findings: &mut Vec<Finding>) {
    for (left_index, left) in rules.iter().enumerate() {
        for right in rules.iter().skip(left_index + 1) {
            if !same_duplicate_scope(left, right) {
                continue;
            }
            let (original, duplicate) =
                if (left.created_unix_ms, &left.id) <= (right.created_unix_ms, &right.id) {
                    (left, right)
                } else {
                    (right, left)
                };
            let mut facts = rule_fact_map(duplicate);
            put_fact(
                &mut facts,
                "other_rule_name",
                FactValue::Text(original.display.clone()),
            );
            put_fact(
                &mut facts,
                "other_rule_id",
                FactValue::Text(original.id.clone()),
            );
            put_fact(
                &mut facts,
                "separate_group_marks_available",
                FactValue::Boolean(false),
            );
            if let Some(finding) = make_finding(
                "PB-R02",
                Severity::Low,
                SubjectKind::Rule,
                duplicate.id.clone(),
                facts,
                now,
            ) {
                findings.push(finding);
            }
        }
    }
}

fn normalized_host(host: Option<&str>) -> String {
    host.unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn host_network(value: &str) -> Option<IpNet> {
    if let Ok(network) = value.parse::<IpNet>() {
        return Some(network);
    }
    let address = value.parse::<std::net::IpAddr>().ok()?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    IpNet::new(address, bits).ok()
}

fn network_covers(upper: &str, lower: &str) -> bool {
    let Some(upper) = host_network(upper) else {
        return false;
    };
    let Some(lower) = host_network(lower) else {
        return false;
    };
    upper.network().is_ipv4() == lower.network().is_ipv4()
        && upper.prefix_len() <= lower.prefix_len()
        && upper.contains(&lower.network())
}

fn wildcard_covers(upper: &str, lower: &str) -> bool {
    let Some(suffix) = upper.strip_prefix("*.") else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    let lower_host = lower.strip_prefix("*.").unwrap_or(lower);
    lower_host == suffix || lower_host.ends_with(&format!(".{suffix}"))
}

fn host_covers(upper: Option<&String>, lower: Option<&String>) -> bool {
    let upper = normalized_host(upper.map(String::as_str));
    let lower = normalized_host(lower.map(String::as_str));
    if upper.is_empty() {
        return true;
    }
    if lower.is_empty() {
        return false;
    }
    upper == lower || network_covers(&upper, &lower) || wildcard_covers(&upper, &lower)
}

fn is_single_destination(host: Option<&String>) -> bool {
    let normalized = normalized_host(host.map(String::as_str));
    if normalized.is_empty() || normalized.contains('*') {
        return false;
    }
    if let Some(network) = host_network(&normalized) {
        let host_bits = if network.network().is_ipv4() { 32 } else { 128 };
        return network.prefix_len() == host_bits;
    }
    !normalized.contains('/')
}

fn ranges_cover(upper: &[PortRange], lower: &[PortRange]) -> bool {
    if lower.is_empty() {
        return upper.is_empty();
    }
    if upper.is_empty() {
        return true;
    }
    let upper = canonical_ranges(upper);
    canonical_ranges(lower).into_iter().all(|(start, end)| {
        upper
            .iter()
            .any(|(upper_start, upper_end)| *upper_start <= start && *upper_end >= end)
    })
}

fn option_covers(upper: &Option<String>, lower: &Option<String>) -> bool {
    upper.is_none() || upper == lower
}

fn application_covers(upper: &CollectedRule, lower: &CollectedRule) -> bool {
    !upper.has_application_limit()
        || (option_covers(&upper.program, &lower.program)
            && option_covers(&upper.program_sha256, &lower.program_sha256)
            && option_covers(&upper.program_script, &lower.program_script)
            && option_covers(&upper.program_script_sha256, &lower.program_script_sha256))
}

fn direction_covers(upper: &str, lower: &str) -> bool {
    upper == lower || upper == "both"
}

fn rule_covers(upper: &CollectedRule, lower: &CollectedRule) -> bool {
    direction_covers(&upper.direction, &lower.direction)
        && application_covers(upper, lower)
        && host_covers(upper.remote_host.as_ref(), lower.remote_host.as_ref())
        && ranges_cover(&upper.ports, &lower.ports)
        && option_covers(&upper.protocol, &lower.protocol)
        && option_covers(&upper.user, &lower.user)
        && option_covers(&upper.interface, &lower.interface)
}

fn evaluate_shadowed_rules(
    rules: &[CollectedRule],
    groups: &BTreeMap<String, bool>,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    for lower in rules
        .iter()
        .filter(|rule| effectively_enabled(rule, groups))
    {
        let shadow = rules
            .iter()
            .filter(|upper| {
                upper.id != lower.id
                    && effectively_enabled(upper, groups)
                    && upper.precedence_index < lower.precedence_index
                    && !upper.is_temporary()
                    && rule_covers(upper, lower)
            })
            .min_by(|left, right| {
                left.precedence_index
                    .cmp(&right.precedence_index)
                    .then_with(|| left.id.cmp(&right.id))
            });
        let Some(shadow) = shadow else {
            continue;
        };
        let mut facts = rule_fact_map(lower);
        put_fact(
            &mut facts,
            "shadow_rule_name",
            FactValue::Text(shadow.display.clone()),
        );
        put_fact(
            &mut facts,
            "shadow_rule_id",
            FactValue::Text(shadow.id.clone()),
        );
        put_fact(
            &mut facts,
            "temporary_upper_rules_conservatively_ignored",
            FactValue::Boolean(true),
        );
        if let Some(finding) = make_finding(
            "PB-R03",
            Severity::Medium,
            SubjectKind::Rule,
            lower.id.clone(),
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_allow_any_rules(
    rules: &[CollectedRule],
    groups: &BTreeMap<String, bool>,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    for rule in rules.iter().filter(|rule| {
        effectively_enabled(rule, groups)
            && rule.action == "allow"
            && !rule.has_application_limit()
            && rule.remote_host.is_none()
            && rule.ports.is_empty()
            && rule.protocol.is_none()
            && rule.user.is_none()
            && rule.interface.is_none()
    }) {
        let direction = match rule.direction.as_str() {
            "inbound" => "incoming",
            "outbound" => "outgoing",
            "both" => "incoming and outgoing",
            _ => rule.direction.as_str(),
        };
        let mut facts = rule_fact_map(rule);
        put_fact(
            &mut facts,
            "direction",
            FactValue::Text(direction.to_string()),
        );
        put_fact(
            &mut facts,
            "shipped_default_rule_evidence_available",
            FactValue::Boolean(false),
        );
        if let Some(finding) = make_finding(
            "PB-R04",
            Severity::High,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_missing_rule_programs(
    rules: &[CollectedRule],
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    for rule in rules {
        let Some(program) = rule.program.as_ref() else {
            continue;
        };
        if rule.program_file_state != "not_found" || !rule.program_file_fixed_local {
            continue;
        }
        let mut facts = rule_fact_map(rule);
        put_fact(&mut facts, "app_path", FactValue::Text(program.clone()));
        put_fact(
            &mut facts,
            "program_file_state",
            FactValue::Text(rule.program_file_state.clone()),
        );
        put_fact(
            &mut facts,
            "fixed_local_drive",
            FactValue::Boolean(rule.program_file_fixed_local),
        );
        if let Some(finding) = make_finding(
            "PB-R14",
            Severity::Low,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            observed_at,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_open_inbound_rules(
    rules: &[CollectedRule],
    groups: &BTreeMap<String, bool>,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    for rule in rules.iter().filter(|rule| {
        effectively_enabled(rule, groups)
            && rule.action == "allow"
            && matches!(rule.direction.as_str(), "inbound" | "both")
            && !rule.ports.is_empty()
            && rule.remote_host.is_none()
            && rule.interface.is_none()
    }) {
        let port_text = canonical_ranges(&rule.ports)
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let mut facts = rule_fact_map(rule);
        put_fact(&mut facts, "port", FactValue::Text(port_text));
        put_fact(
            &mut facts,
            "protocol",
            FactValue::Text(rule.protocol.clone().unwrap_or_else(|| "any".into())),
        );
        if let Some(finding) = make_finding(
            "PB-R05",
            Severity::High,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_default_policy(
    input_policy: &str,
    mode: &str,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    for (direction, is_allow, subject_id) in [
        (
            "incoming",
            input_policy == "allow_all",
            "firewall.default.inbound",
        ),
        (
            "outgoing",
            mode == "silent_allow",
            "firewall.default.outbound",
        ),
    ] {
        if !is_allow {
            continue;
        }
        let mut facts = FactMap::new();
        put_fact(&mut facts, "direction", FactValue::Text(direction.into()));
        put_fact(
            &mut facts,
            "policy",
            FactValue::Text(if direction == "incoming" {
                input_policy.into()
            } else {
                mode.into()
            }),
        );
        if let Some(finding) = make_finding(
            "PB-R06",
            Severity::Medium,
            SubjectKind::System,
            subject_id,
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn same_exact_match_scope(left: &CollectedRule, right: &CollectedRule) -> bool {
    left.direction == right.direction
        && left.program == right.program
        && left.program_sha256 == right.program_sha256
        && left.program_script == right.program_script
        && left.program_script_sha256 == right.program_script_sha256
        && normalized_host(left.remote_host.as_deref())
            == normalized_host(right.remote_host.as_deref())
        && canonical_ranges(&left.ports) == canonical_ranges(&right.ports)
        && left.protocol == right.protocol
        && left.user == right.user
        && left.interface == right.interface
}

fn action_side(action: &str) -> Option<bool> {
    match action {
        "allow" => Some(true),
        "block" | "reject" => Some(false),
        _ => None,
    }
}

fn evaluate_priority_conflicts(
    rules: &[CollectedRule],
    groups: &BTreeMap<String, bool>,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    let active = rules
        .iter()
        .filter(|rule| effectively_enabled(rule, groups))
        .collect::<Vec<_>>();
    for (left_index, left) in active.iter().enumerate() {
        for right in active.iter().skip(left_index + 1) {
            if left.priority != right.priority || !same_exact_match_scope(left, right) {
                continue;
            }
            let (Some(left_allow), Some(right_allow)) =
                (action_side(&left.action), action_side(&right.action))
            else {
                continue;
            };
            if left_allow == right_allow {
                continue;
            }
            let (first, second) = if left.id <= right.id {
                (*left, *right)
            } else {
                (*right, *left)
            };
            let mut facts = rule_fact_map(first);
            put_fact(
                &mut facts,
                "other_rule_name",
                FactValue::Text(second.display.clone()),
            );
            put_fact(
                &mut facts,
                "other_rule_id",
                FactValue::Text(second.id.clone()),
            );
            put_fact(
                &mut facts,
                "non_overlapping_zone_evidence_available",
                FactValue::Boolean(false),
            );
            if let Some(finding) = make_finding(
                "PB-R10",
                Severity::Medium,
                SubjectKind::Rule,
                first.id.clone(),
                facts,
                now,
            ) {
                findings.push(finding);
            }
        }
    }
}

fn evaluate_rules_without_notes(
    rules: &[CollectedRule],
    now: UnixMillis,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_rule_without_note_min_age_ms =
        scale_direct(RULE_WITHOUT_NOTE_MIN_AGE_MS, sensitivity);
    for rule in rules.iter().filter(|rule| {
        rule.is_permanent()
            && rule.note.trim().is_empty()
            && now.0.saturating_sub(rule.created_unix_ms) >= scaled_rule_without_note_min_age_ms
            && !rule.id.starts_with("builtin-")
    }) {
        let mut facts = rule_fact_map(rule);
        put_fact(
            &mut facts,
            "age_days",
            FactValue::Integer(now.0.saturating_sub(rule.created_unix_ms) / DAY_MS),
        );
        if let Some(finding) = make_finding(
            "PB-R11",
            Severity::Low,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            now,
        ) {
            findings.push(finding);
        }
    }
}

fn evaluate_ungrouped_rules(
    rules: &[CollectedRule],
    now: UnixMillis,
    no_groups_at_all: bool,
    dismissal_evidence_available: bool,
    rule_inventory_complete: bool,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_rules_without_group_threshold =
        scale_direct(RULES_WITHOUT_GROUP_THRESHOLD, sensitivity);
    let count = rules
        .iter()
        .filter(|rule| rule.group.trim().is_empty())
        .count();
    if count as i64 <= scaled_rules_without_group_threshold || !rule_inventory_complete {
        return;
    }
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "count",
        FactValue::Integer(count.min(i64::MAX as usize) as i64),
    );
    put_fact(
        &mut facts,
        "user_has_no_groups",
        FactValue::Boolean(no_groups_at_all),
    );
    put_fact(
        &mut facts,
        "dismissal_evidence_available",
        FactValue::Boolean(dismissal_evidence_available),
    );
    if let Some(finding) = make_finding(
        "PB-R12",
        Severity::Low,
        SubjectKind::System,
        "firewall.ungrouped_rules",
        facts,
        now,
    ) {
        findings.push(finding);
    }
}

fn evaluate_broad_port_rules(
    rules: &[CollectedRule],
    groups: &BTreeMap<String, bool>,
    now: UnixMillis,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_broad_port_range_threshold_ports =
        scale_direct(BROAD_PORT_RANGE_THRESHOLD_PORTS, sensitivity);
    for rule in rules.iter().filter(|rule| {
        effectively_enabled(rule, groups)
            && rule.action == "allow"
            && rule.covered_port_count > scaled_broad_port_range_threshold_ports
            && !(rule.has_application_limit() && is_single_destination(rule.remote_host.as_ref()))
    }) {
        let port_range = canonical_ranges(&rule.ports)
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let mut facts = rule_fact_map(rule);
        put_fact(&mut facts, "port_range", FactValue::Text(port_range));
        put_fact(
            &mut facts,
            "covered_port_count",
            FactValue::Integer(rule.covered_port_count),
        );
        if let Some(finding) = make_finding(
            "PB-R13",
            Severity::Medium,
            SubjectKind::Rule,
            rule.id.clone(),
            facts,
            now,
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
    vendor: String,
    addresses: Vec<String>,
}

fn collected_network_devices(snapshot: &FactSnapshot) -> Vec<CollectedNetworkDevice> {
    scoped_rows(snapshot, "network_device")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?.to_string();
            let mut addresses = text_list_field(&fields, "ipv4_addresses");
            addresses.extend(text_list_field(&fields, "ipv6_addresses"));
            Some(CollectedNetworkDevice {
                display: text_field(&fields, "display").unwrap_or(&id).to_string(),
                mac: text_field(&fields, "mac")
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                vendor: text_field(&fields, "vendor")
                    .unwrap_or_default()
                    .to_string(),
                addresses,
                id,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
struct CollectedForwardedRule {
    id: String,
    display: String,
    enabled: bool,
    device_ref: String,
    device_mac: Option<String>,
    device_ips: Vec<String>,
    match_by: String,
    direction: String,
    action: String,
    destination: String,
    protocol: String,
    remote_ports: Vec<String>,
    expiry: String,
    created_unix_ms: i64,
    note: String,
    hit_count: i64,
}

fn collected_forwarded_rules(snapshot: &FactSnapshot) -> Vec<CollectedForwardedRule> {
    let mut rules = scoped_rows(snapshot, "forwarded_device_rule")
        .into_values()
        .filter_map(|fields| {
            let id = text_field(&fields, "id")?;
            Some(CollectedForwardedRule {
                id: id.to_string(),
                display: text_field(&fields, "display").unwrap_or(id).to_string(),
                enabled: bool_field(&fields, "enabled").unwrap_or(false),
                device_ref: text_field(&fields, "device_ref")
                    .unwrap_or_default()
                    .to_string(),
                device_mac: optional_text(text_field(&fields, "device_mac").unwrap_or_default())
                    .map(|value| value.to_ascii_lowercase()),
                device_ips: text_list_field(&fields, "device_ips"),
                match_by: text_field(&fields, "match_by").unwrap_or("ip").to_string(),
                direction: text_field(&fields, "direction")
                    .unwrap_or_default()
                    .to_string(),
                action: text_field(&fields, "action")
                    .unwrap_or_default()
                    .to_string(),
                destination: text_field(&fields, "destination")
                    .unwrap_or_default()
                    .to_string(),
                protocol: text_field(&fields, "protocol")
                    .unwrap_or_default()
                    .to_string(),
                remote_ports: text_list_field(&fields, "remote_ports"),
                expiry: text_field(&fields, "expiry").unwrap_or("never").to_string(),
                created_unix_ms: integer_field(&fields, "created").unwrap_or(0),
                note: text_field(&fields, "note").unwrap_or_default().to_string(),
                hit_count: integer_field(&fields, "hit_count").unwrap_or(0),
            })
        })
        .collect::<Vec<_>>();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    rules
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
            !device.mac.is_empty() && rule.device_mac.as_deref() == Some(device.mac.as_str())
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

fn evaluate_forwarded_devices_without_rules(
    snapshot: &FactSnapshot,
    forwarding_enabled: bool,
    forwarded_set_full: bool,
    forwarded_rule_inventory_complete: bool,
    network_device_inventory_complete: bool,
    findings: &mut Vec<Finding>,
) {
    if !forwarding_enabled || !forwarded_rule_inventory_complete {
        return;
    }
    let devices = collected_network_devices(snapshot);
    let rules = collected_forwarded_rules(snapshot);
    let possible_uncorrelated_mac_rule = !network_device_inventory_complete
        && rules.iter().any(|rule| {
            rule.match_by == "mac"
                && rule.device_mac.is_some()
                && forwarded_rule_active(rule, snapshot.collected_at)
        });
    for (family, address) in forwarded_sources(snapshot) {
        let device = devices
            .iter()
            .find(|device| ip_list_contains(&device.addresses, &address));
        if rules
            .iter()
            .any(|rule| forwarded_rule_covers(rule, &address, device, snapshot.collected_at))
        {
            continue;
        }
        if possible_uncorrelated_mac_rule {
            continue;
        }
        let subject_id = device.map_or_else(
            || format!("forwarded:{family}:{address}"),
            |device| device.id.clone(),
        );
        let device_name = device.map_or_else(|| address.clone(), |device| device.display.clone());
        let mut facts = FactMap::new();
        put_fact(&mut facts, "device_name", FactValue::Text(device_name));
        put_fact(&mut facts, "address", FactValue::Text(address));
        put_fact(&mut facts, "family", FactValue::Text(family));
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
            "PB-R15",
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

#[derive(Clone, Debug)]
struct CollectedRuleGroup {
    name: String,
    enabled: bool,
    built_in: bool,
    protected: bool,
    note: String,
}

fn collected_rule_group_details(snapshot: &FactSnapshot) -> Vec<CollectedRuleGroup> {
    let mut groups = scoped_rows(snapshot, "rule_group")
        .into_values()
        .filter_map(|fields| {
            let name = text_field(&fields, "name")?.to_string();
            (!name.is_empty()).then_some(CollectedRuleGroup {
                enabled: bool_field(&fields, "enabled").unwrap_or(true),
                built_in: bool_field(&fields, "built_in").unwrap_or(false),
                protected: bool_field(&fields, "protected").unwrap_or(false),
                note: text_field(&fields, "note").unwrap_or_default().to_string(),
                name,
            })
        })
        .collect::<Vec<_>>();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    groups
}

fn singleton_text_list(snapshot: &FactSnapshot, collection: &str, field: &str) -> Vec<String> {
    match singleton_value(snapshot, collection, field) {
        Some(FactValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn system_facts(pairs: &[(&str, FactValue)]) -> FactMap {
    let mut facts = FactMap::new();
    for (name, value) in pairs {
        put_fact(&mut facts, name, value.clone());
    }
    facts
}

fn push_system_finding(
    kind: &str,
    severity: Severity,
    subject_id: impl Into<String>,
    facts: FactMap,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if let Some(finding) = make_finding(kind, severity, SubjectKind::System, subject_id, facts, now)
    {
        findings.push(finding);
    }
}

fn canonical_expired_rule_set_subject(recent: &[(String, i64)]) -> String {
    let mut sorted = recent.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>();
    sorted.sort_unstable();
    let mut subject = String::from("temporary-rules-expired");
    for id in sorted {
        subject.push('|');
        subject.push_str(&id.len().to_string());
        subject.push(':');
        subject.push_str(id);
    }
    subject
}

fn evaluate_status_history_rules(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let now = snapshot.collected_at;
    let uptime_ms = exact_integer(snapshot, "status.app.uptime_ms");

    if let Some(off_since) = exact_integer(snapshot, "status.firewall.off_since_ms") {
        let scaled_startup_grace = scale_direct(APP_STARTUP_GRACE_MS, sensitivity);
        let startup_grace = uptime_ms.is_none_or(|uptime| uptime < scaled_startup_grace);
        let off_duration = now.0.saturating_sub(off_since);
        // Verification found no firewall timed-pause model, so the optional
        // pause_end suppression is honestly absent rather than guessed.
        if !startup_grace && off_duration >= scale_direct(FIREWALL_OFF_DURATION_MS, sensitivity) {
            push_system_finding(
                "PB-R07",
                Severity::High,
                "firewall.enabled",
                system_facts(&[
                    ("since", FactValue::Text(format_unix_ms_minutes(off_since))),
                    ("off_since_ms", FactValue::TimestampUnixMs(off_since)),
                ]),
                now,
                findings,
            );
        }
    }

    if let Some(unreachable_since) = exact_integer(snapshot, "status.daemon.unreachable_since_ms") {
        // The approved PB-R08 card explicitly names the first 30 seconds, so
        // this exclusion is fixed card wording rather than a sensitivity-scaled
        // detection threshold.
        let startup_grace =
            uptime_ms.is_none_or(|uptime| uptime < SERVICE_CONNECT_STARTUP_GRACE_MS);
        let unreachable_duration = now.0.saturating_sub(unreachable_since);
        if !startup_grace
            && unreachable_duration >= scale_direct(DAEMON_UNREACHABLE_DURATION_MS, sensitivity)
        {
            push_system_finding(
                "PB-R08",
                Severity::High,
                "firewall.daemon-reachable",
                system_facts(&[
                    (
                        "since",
                        FactValue::Text(format_unix_ms_minutes(unreachable_since)),
                    ),
                    (
                        "unreachable_since_ms",
                        FactValue::TimestampUnixMs(unreachable_since),
                    ),
                ]),
                now,
                findings,
            );
        }
    }

    let expired_ids = exact_text_list(snapshot, "status.rules.expired_recent");
    let expired_ts = exact_integer_list(snapshot, "status.rules.expired_recent_ts_ms");
    if !expired_ids.is_empty() && expired_ids.len() == expired_ts.len() {
        let scaled_window = scale_inverse(RULE_EXPIRY_WINDOW_MS, sensitivity);
        let cutoff = now.0.saturating_sub(scaled_window);
        let recent = expired_ids
            .iter()
            .zip(expired_ts.iter())
            .filter(|(_, ts)| **ts >= cutoff)
            .map(|(id, ts)| (id.clone(), *ts))
            .collect::<Vec<_>>();
        if !recent.is_empty() {
            let subject_id = canonical_expired_rule_set_subject(&recent);
            let mut facts = FactMap::new();
            put_fact(
                &mut facts,
                "count",
                FactValue::Integer(recent.len().min(i64::MAX as usize) as i64),
            );
            put_fact(
                &mut facts,
                "rule_names",
                FactValue::TextList(recent.iter().map(|(id, _)| id.clone()).collect()),
            );
            put_fact(
                &mut facts,
                "expiry_times_ms",
                FactValue::IntegerList(recent.iter().map(|(_, ts)| *ts).collect()),
            );
            push_system_finding("PB-R09", Severity::Low, subject_id, facts, now, findings);
        }
    }
}

fn evaluate_firewall_system_state_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_large_firewall_rule_list_threshold_rules =
        scale_direct(LARGE_FIREWALL_RULE_LIST_THRESHOLD_RULES, sensitivity);
    let now = snapshot.collected_at;
    let enabled = singleton_bool(snapshot, "firewall", "enabled");
    let active = singleton_bool(snapshot, "firewall", "active");
    if enabled == Some(true) && active == Some(false) {
        push_system_finding(
            "PB-R17",
            Severity::High,
            "firewall.backend-active",
            system_facts(&[(
                "backend",
                FactValue::Text(
                    singleton_text(snapshot, "firewall", "backend")
                        .unwrap_or("unknown")
                        .to_string(),
                ),
            )]),
            now,
            findings,
        );
    }

    let warnings = singleton_text_list(snapshot, "firewall", "warnings");
    if !warnings.is_empty() {
        push_system_finding(
            "PB-R18",
            Severity::Medium,
            "firewall.status-warnings",
            system_facts(&[("warnings", FactValue::TextList(warnings))]),
            now,
            findings,
        );
    }

    if let Some(error) =
        singleton_text(snapshot, "firewall", "last_error").filter(|error| !error.trim().is_empty())
    {
        push_system_finding(
            "PB-R19",
            Severity::High,
            "firewall.last-error",
            system_facts(&[("error", FactValue::Text(error.to_string()))]),
            now,
            findings,
        );
    }

    if singleton_bool(snapshot, "firewall", "prompt_fail_open") == Some(true) {
        push_system_finding(
            "PB-R20",
            Severity::High,
            "firewall.failure-mode",
            FactMap::new(),
            now,
            findings,
        );
    }

    let threat_enabled = singleton_bool(snapshot, "firewall", "threat_firewall_enabled");
    let threat_active = singleton_bool(snapshot, "firewall", "threat_firewall_active");
    if threat_enabled == Some(true) && threat_active == Some(false) {
        push_system_finding(
            "PB-R21",
            Severity::High,
            "firewall.threat-inactive",
            FactMap::new(),
            now,
            findings,
        );
    }
    if threat_enabled == Some(true)
        && threat_active == Some(true)
        && singleton_integer(snapshot, "firewall", "threat_firewall_indicators") == Some(0)
    {
        push_system_finding(
            "PB-R22",
            Severity::Medium,
            "firewall.threat-empty",
            FactMap::new(),
            now,
            findings,
        );
    }

    if singleton_bool(snapshot, "firewall", "dns_bypass_enabled") == Some(true)
        && singleton_bool(snapshot, "firewall", "dns_bypass_active") == Some(false)
    {
        push_system_finding(
            "PB-R23",
            Severity::Medium,
            "firewall.dns-bypass-inactive",
            FactMap::new(),
            now,
            findings,
        );
    }
    if singleton_bool(snapshot, "dns_bypass", "config_enabled") == Some(true)
        && singleton_bool(snapshot, "dns_bypass", "config_block_public_doh") == Some(false)
    {
        push_system_finding(
            "PB-R24",
            Severity::Low,
            "firewall.dns-bypass-public-doh",
            FactMap::new(),
            now,
            findings,
        );
    }

    let forwarding_enabled = singleton_bool(snapshot, "firewall", "forwarding_enabled");
    if forwarding_enabled == Some(true)
        && singleton_text(snapshot, "firewall", "forwarding_policy") == Some("accept")
    {
        push_system_finding(
            "PB-R25",
            Severity::Medium,
            "firewall.forwarding-default-accept",
            FactMap::new(),
            now,
            findings,
        );
    }
    if forwarding_enabled == Some(true)
        && singleton_bool(snapshot, "firewall", "forwarding_traffic_available") == Some(false)
    {
        push_system_finding(
            "PB-R26",
            Severity::Low,
            "firewall.forwarding-evidence-unavailable",
            FactMap::new(),
            now,
            findings,
        );
    }
    if singleton_bool(snapshot, "firewall", "forwarding_top_talker_set_full") == Some(true) {
        let retained_count =
            singleton_integer(snapshot, "firewall", "forwarding_tracked_device_count")
                .or_else(|| {
                    singleton_integer(
                        snapshot,
                        "firewall",
                        "forwarding_top_talker_set_limit_per_family",
                    )
                })
                .unwrap_or_default();
        push_system_finding(
            "PB-R27",
            Severity::Medium,
            "firewall.forwarding-evidence-full",
            system_facts(&[(
                "retained_forwarded_source_count",
                FactValue::Integer(retained_count),
            )]),
            now,
            findings,
        );
    }

    if let Some(rule_count) = singleton_integer(snapshot, "firewall", "rule_count")
        && rule_count >= scaled_large_firewall_rule_list_threshold_rules
    {
        push_system_finding(
            "PB-R28",
            Severity::Low,
            "firewall.rule-count",
            system_facts(&[("firewall_rule_count", FactValue::Integer(rule_count))]),
            now,
            findings,
        );
    }
}

fn rule_age_ms(rule_created_unix_ms: i64, now: UnixMillis) -> Option<i64> {
    (rule_created_unix_ms > 0).then(|| now.0.saturating_sub(rule_created_unix_ms))
}

fn rule_ports_text(rule: &CollectedRule) -> String {
    if rule.ports.is_empty() {
        return "all ports".into();
    }
    canonical_ranges(&rule.ports)
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn effective_covered_port_count(rule: &CollectedRule) -> i64 {
    if rule.ports.is_empty() {
        65_535
    } else {
        rule.covered_port_count
    }
}

fn push_rule_finding(
    kind: &str,
    severity: Severity,
    rule: &CollectedRule,
    facts: FactMap,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if let Some(finding) = make_finding(
        kind,
        severity,
        SubjectKind::Rule,
        rule.id.clone(),
        facts,
        now,
    ) {
        findings.push(finding);
    }
}

fn evaluate_host_rule_hygiene_batch2(
    rules: &[CollectedRule],
    now: UnixMillis,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_disabled_rule_with_traffic_min_age_ms =
        scale_direct(DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS, sensitivity);
    let scaled_rule_without_note_min_age_ms =
        scale_direct(RULE_WITHOUT_NOTE_MIN_AGE_MS, sensitivity);
    let scaled_broad_reject_rule_threshold_ports =
        scale_direct(BROAD_REJECT_RULE_THRESHOLD_PORTS, sensitivity);
    let scaled_inbound_allow_many_ports_threshold =
        scale_direct(INBOUND_ALLOW_MANY_PORTS_THRESHOLD, sensitivity);
    let scaled_very_long_temporary_rule_seconds =
        scale_direct(VERY_LONG_TEMPORARY_RULE_SECONDS, sensitivity);
    let scaled_old_once_rule_min_age_ms = scale_direct(OLD_ONCE_RULE_MIN_AGE_MS, sensitivity);
    for rule in rules {
        let age_ms = rule_age_ms(rule.created_unix_ms, now);
        if !rule.enabled
            && rule.hit_count > 0
            && age_ms.is_some_and(|age| age >= scaled_disabled_rule_with_traffic_min_age_ms)
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "days",
                FactValue::Integer(age_ms.unwrap_or_default() / DAY_MS),
            );
            put_fact(&mut facts, "hits", FactValue::Integer(rule.hit_count));
            push_rule_finding("PB-R29", Severity::Low, rule, facts, now, findings);
        }

        let inbound_or_both = matches!(rule.direction.as_str(), "inbound" | "both");
        let outbound_or_both = matches!(rule.direction.as_str(), "outbound" | "both");
        if rule.enabled
            && inbound_or_both
            && rule.action == "allow"
            && rule.is_permanent()
            && rule.note.trim().is_empty()
            && age_ms.is_some_and(|age| age >= scaled_rule_without_note_min_age_ms)
        {
            push_rule_finding(
                "PB-R30",
                Severity::Low,
                rule,
                rule_fact_map(rule),
                now,
                findings,
            );
        }

        if rule.enabled
            && rule.action == "allow"
            && rule.program.is_some()
            && rule.program_sha256.is_none()
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "app",
                FactValue::Text(rule.program.clone().unwrap_or_default()),
            );
            push_rule_finding("PB-R31", Severity::Medium, rule, facts, now, findings);
        }
        if rule.enabled
            && rule.action == "allow"
            && rule.program_script.is_some()
            && rule.program_script_sha256.is_none()
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "app",
                FactValue::Text(rule.program_script.clone().unwrap_or_default()),
            );
            push_rule_finding("PB-R32", Severity::Medium, rule, facts, now, findings);
        }

        if rule.enabled
            && rule.action == "prompt"
            && rule.remote_host.is_none()
            && rule.ports.is_empty()
        {
            push_rule_finding(
                "PB-R33",
                Severity::Medium,
                rule,
                rule_fact_map(rule),
                now,
                findings,
            );
        }
        if rule.enabled
            && rule.action == "reject"
            && effective_covered_port_count(rule) >= scaled_broad_reject_rule_threshold_ports
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "port_range",
                FactValue::Text(rule_ports_text(rule)),
            );
            push_rule_finding("PB-R34", Severity::Medium, rule, facts, now, findings);
        }
        if rule.enabled
            && inbound_or_both
            && rule.action == "allow"
            && effective_covered_port_count(rule) >= scaled_inbound_allow_many_ports_threshold
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "inbound_open_port_count",
                FactValue::Integer(effective_covered_port_count(rule)),
            );
            push_rule_finding("PB-R35", Severity::Medium, rule, facts, now, findings);
        }
        if rule.enabled && inbound_or_both && rule.action == "allow" && rule.protocol.is_none() {
            let mut facts = rule_fact_map(rule);
            let port = if rule.ports.is_empty() {
                "any".to_string()
            } else {
                rule_ports_text(rule)
            };
            put_fact(&mut facts, "port", FactValue::Text(port));
            push_rule_finding("PB-R36", Severity::Medium, rule, facts, now, findings);
        }
        if rule.enabled && outbound_or_both && rule.action == "allow" && rule.user.is_none() {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "app",
                FactValue::Text(
                    rule.program
                        .clone()
                        .unwrap_or_else(|| "any application".to_string()),
                ),
            );
            push_rule_finding("PB-R37", Severity::Low, rule, facts, now, findings);
        }

        if rule.lifetime.starts_with("timed:")
            && rule.lifetime_seconds > scaled_very_long_temporary_rule_seconds
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "days",
                FactValue::Integer(rule.lifetime_seconds / (24 * 60 * 60)),
            );
            push_rule_finding("PB-R38", Severity::Low, rule, facts, now, findings);
        }
        if rule.enabled
            && inbound_or_both
            && rule.action == "allow"
            && rule.lifetime == "until_reboot"
        {
            let mut facts = rule_fact_map(rule);
            let port = if rule.ports.is_empty() {
                "any".to_string()
            } else {
                rule_ports_text(rule)
            };
            put_fact(&mut facts, "port", FactValue::Text(port));
            push_rule_finding("PB-R39", Severity::Medium, rule, facts, now, findings);
        }
        if rule.lifetime == "once"
            && age_ms.is_some_and(|age| age >= scaled_old_once_rule_min_age_ms)
            && rule.hit_count == rule.lifetime_hit_baseline
        {
            let mut facts = rule_fact_map(rule);
            put_fact(
                &mut facts,
                "days",
                FactValue::Integer(age_ms.unwrap_or_default() / DAY_MS),
            );
            push_rule_finding("PB-R40", Severity::Low, rule, facts, now, findings);
        }
    }
}

fn evaluate_rule_group_hygiene_batch2(
    snapshot: &FactSnapshot,
    rules: &[CollectedRule],
    rule_inventory_complete: bool,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_busy_rule_group_threshold = scale_direct(BUSY_RULE_GROUP_THRESHOLD, sensitivity);
    let now = snapshot.collected_at;
    let groups = collected_rule_group_details(snapshot);
    for rule in rules
        .iter()
        .filter(|rule| rule.enabled && !rule.group.trim().is_empty())
    {
        let Some(group) = groups.iter().find(|group| group.name == rule.group) else {
            continue;
        };
        if group.enabled {
            continue;
        }
        let mut facts = rule_fact_map(rule);
        put_fact(&mut facts, "group", FactValue::Text(group.name.clone()));
        push_rule_finding("PB-R41", Severity::Medium, rule, facts, now, findings);
    }

    for group in groups
        .iter()
        .filter(|group| !group.built_in && !group.protected)
    {
        let member_count = rules
            .iter()
            .filter(|rule| rule.group == group.name)
            .count()
            .min(i64::MAX as usize) as i64;
        if member_count == 0 {
            if !rule_inventory_complete {
                continue;
            }
            push_system_finding(
                "PB-R42",
                Severity::Low,
                format!("firewall.rule-group:{}", group.name),
                system_facts(&[("group", FactValue::Text(group.name.clone()))]),
                now,
                findings,
            );
        } else if member_count >= scaled_busy_rule_group_threshold && group.note.trim().is_empty() {
            push_system_finding(
                "PB-R43",
                Severity::Low,
                format!("firewall.rule-group:{}", group.name),
                system_facts(&[
                    ("group", FactValue::Text(group.name.clone())),
                    ("group_rule_count", FactValue::Integer(member_count)),
                ]),
                now,
                findings,
            );
        }
    }
}

fn forwarded_rule_device_name(rule: &CollectedForwardedRule) -> String {
    if !rule.display.trim().is_empty() {
        rule.display.clone()
    } else if !rule.device_ref.trim().is_empty() {
        rule.device_ref.clone()
    } else {
        rule.device_ips
            .first()
            .cloned()
            .unwrap_or_else(|| rule.id.clone())
    }
}

fn forwarded_rule_address(rule: &CollectedForwardedRule) -> String {
    rule.device_ips
        .first()
        .cloned()
        .filter(|address| !address.trim().is_empty())
        .unwrap_or_else(|| rule.device_ref.clone())
}

fn forwarded_rule_facts(rule: &CollectedForwardedRule) -> FactMap {
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "device_name",
        FactValue::Text(forwarded_rule_device_name(rule)),
    );
    put_fact(
        &mut facts,
        "address",
        FactValue::Text(forwarded_rule_address(rule)),
    );
    put_fact(&mut facts, "rule_id", FactValue::Text(rule.id.clone()));
    if let Some(mac) = &rule.device_mac {
        put_fact(&mut facts, "mac", FactValue::Text(mac.clone()));
    }
    facts
}

fn push_forwarded_rule_finding(
    kind: &str,
    severity: Severity,
    rule: &CollectedForwardedRule,
    facts: FactMap,
    now: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if let Some(finding) = make_finding(
        kind,
        severity,
        SubjectKind::Rule,
        format!("forwarded-device-rule:{}", rule.id),
        facts,
        now,
    ) {
        findings.push(finding);
    }
}

fn normalized_mac_text(value: &str) -> String {
    crate::network::normalize_mac(value)
}

fn correlate_device_by_address<'a>(
    rule: &CollectedForwardedRule,
    devices: &'a [CollectedNetworkDevice],
) -> Option<&'a CollectedNetworkDevice> {
    devices.iter().find(|device| {
        rule.device_ips
            .iter()
            .any(|address| ip_list_contains(&device.addresses, address))
    })
}

fn evaluate_forwarded_rule_hygiene_batch2(
    snapshot: &FactSnapshot,
    sensitivity: AssistantSensitivity,
    findings: &mut Vec<Finding>,
) {
    let scaled_forwarded_rule_without_note_min_age_ms =
        scale_direct(FORWARDED_RULE_WITHOUT_NOTE_MIN_AGE_MS, sensitivity);
    let scaled_unused_forwarded_rule_min_age_ms =
        scale_direct(UNUSED_FORWARDED_RULE_MIN_AGE_MS, sensitivity);
    let now = snapshot.collected_at;
    let rules = collected_forwarded_rules(snapshot);
    let devices = collected_network_devices(snapshot);
    let backend = singleton_text(snapshot, "firewall", "backend").unwrap_or_default();
    let mac_pin_supported = backend == "linux-nftables";

    for rule in &rules {
        if rule.enabled
            && rule.action == "allow"
            && rule.destination.trim().is_empty()
            && rule.remote_ports.is_empty()
        {
            push_forwarded_rule_finding(
                "PB-R44",
                Severity::High,
                rule,
                forwarded_rule_facts(rule),
                now,
                findings,
            );
        }
        if rule.enabled
            && rule.action == "allow"
            && rule.direction == "both"
            && rule.remote_ports.is_empty()
        {
            push_forwarded_rule_finding(
                "PB-R45",
                Severity::Medium,
                rule,
                forwarded_rule_facts(rule),
                now,
                findings,
            );
        }

        let age_ms = rule_age_ms(rule.created_unix_ms, now);
        if rule.enabled
            && rule.expiry == "never"
            && rule.note.trim().is_empty()
            && age_ms.is_some_and(|age| age >= scaled_forwarded_rule_without_note_min_age_ms)
        {
            push_forwarded_rule_finding(
                "PB-R46",
                Severity::Low,
                rule,
                forwarded_rule_facts(rule),
                now,
                findings,
            );
        }
        if rule.enabled
            && rule.hit_count == 0
            && age_ms.is_some_and(|age| age >= scaled_unused_forwarded_rule_min_age_ms)
        {
            let mut facts = forwarded_rule_facts(rule);
            put_fact(
                &mut facts,
                "days",
                FactValue::Integer(age_ms.unwrap_or_default() / DAY_MS),
            );
            push_forwarded_rule_finding("PB-R47", Severity::Low, rule, facts, now, findings);
        }

        if rule.match_by == "ip"
            && rule.device_mac.is_none()
            && mac_pin_supported
            && let Some(device) = correlate_device_by_address(rule, &devices)
        {
            let mac = normalized_mac_text(&device.mac);
            if !mac.is_empty() {
                let mut facts = forwarded_rule_facts(rule);
                put_fact(&mut facts, "mac", FactValue::Text(mac));
                push_forwarded_rule_finding("PB-R48", Severity::Medium, rule, facts, now, findings);
            }
        }
        if let Some(rule_mac) = rule.device_mac.as_deref() {
            let rule_mac = normalized_mac_text(rule_mac);
            if !rule_mac.is_empty()
                && devices.iter().any(|device| {
                    normalized_mac_text(&device.mac) == rule_mac
                        && device.vendor.trim().eq_ignore_ascii_case("private address")
                })
            {
                push_forwarded_rule_finding(
                    "PB-R49",
                    Severity::Medium,
                    rule,
                    forwarded_rule_facts(rule),
                    now,
                    findings,
                );
            }
        }
    }

    let mut seen: BTreeMap<
        (String, String, String, String, String, String),
        &CollectedForwardedRule,
    > = BTreeMap::new();
    for rule in rules.iter().filter(|rule| rule.enabled) {
        let shape = (
            rule.device_ref.clone(),
            rule.action.clone(),
            rule.direction.clone(),
            rule.destination.clone(),
            rule.protocol.clone(),
            rule.remote_ports.join(","),
        );
        if let Some(first) = seen.get(&shape) {
            let mut facts = forwarded_rule_facts(rule);
            put_fact(
                &mut facts,
                "other_rule_id",
                FactValue::Text(first.id.clone()),
            );
            if let Some(finding) = make_finding(
                "PB-R50",
                Severity::Low,
                SubjectKind::Rule,
                format!("forwarded-device-rule-duplicate:{}:{}", first.id, rule.id),
                facts,
                now,
            ) {
                findings.push(finding);
            }
        } else {
            seen.insert(shape, rule);
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/rules_policy.rs"]
mod tests;
