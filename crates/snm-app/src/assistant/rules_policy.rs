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
mod tests {
    use super::*;
    use crate::assistant::facts::{FactCollectorInput, collect_facts};
    use crate::assistant::status_history::{
        StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
        status_history_snapshot_for_test,
    };
    use crate::assistant::store::AssistantDismissal;
    use crate::network::{NetworkDevice, NetworkInventory};
    use snm_core::{
        FirewallDaemonStatus, FirewallRule, FirewallRuleGroup, ForwardedDeviceMatchBy,
        ForwardedDeviceRule, ForwardedDeviceRuleAction, ForwardedDeviceRuleDirection,
        ForwardedDeviceRuleExpiry, ForwardingPolicy, RuleAction, RuleDirection, RuleLifetime,
        RulePriority,
    };

    const NOW: i64 = 100 * DAY_MS;
    const NOW_U64: u64 = NOW as u64;

    fn group(name: &str) -> FirewallRuleGroup {
        FirewallRuleGroup {
            name: name.into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        }
    }

    fn rule(id: &str) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("example.com".into()),
            remote_ports: vec![PortRange::single(443)],
            protocol: Some("tcp".into()),
            lifetime: RuleLifetime::Permanent,
            priority: RulePriority::Normal,
            group: "User rules".into(),
            note: "user note".into(),
            created_unix_ms: NOW_U64.saturating_sub(40 * 24 * 60 * 60 * 1000),
            ..FirewallRule::default()
        }
    }

    fn status_with_rules(rules: Vec<FirewallRule>) -> FirewallDaemonStatus {
        FirewallDaemonStatus {
            enabled: true,
            active: true,
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            prompt_fail_open: false,
            rule_count: rules.len(),
            rules,
            rule_groups: vec![group("User rules")],
            ..FirewallDaemonStatus::default()
        }
    }

    fn evaluate_status(status: &FirewallDaemonStatus) -> RulesPolicyEvaluation {
        evaluate_status_with_dismissals(status, &[])
    }

    fn evaluate_status_with_dismissals(
        status: &FirewallDaemonStatus,
        dismissals: &[AssistantDismissal],
    ) -> RulesPolicyEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                dismissals: Some(dismissals),
                ..RulesPolicyContext::default()
            },
        )
    }

    fn finding<'a>(evaluation: &'a RulesPolicyEvaluation, kind: &str) -> Option<&'a Finding> {
        evaluation
            .findings
            .iter()
            .find(|finding| finding.kind.as_str() == kind)
    }

    fn fact_text(finding: &Finding, name: &str) -> Option<String> {
        match finding.facts.get(&FactKey::new(name).ok()?) {
            Some(FactValue::Text(value)) => Some(value.clone()),
            Some(FactValue::Integer(value)) => Some(value.to_string()),
            _ => None,
        }
    }

    #[test]
    fn unused_rule_thresholds_and_temporary_not_when_are_exact() {
        let mut fires = rule("old-unused");
        fires.created_unix_ms = NOW_U64 - 40 * 24 * 60 * 60 * 1000;
        fires.last_hit_unix_ms = NOW_U64 - (UNUSED_RULE_WITHOUT_HIT_MS as u64);
        let evaluation = evaluate_status(&status_with_rules(vec![fires]));
        let unused = finding(&evaluation, "PB-R01").expect("exact no-hit threshold fires");
        assert_eq!(fact_text(unused, "days"), Some("30".into()));

        let mut recent_hit = rule("recent-hit");
        recent_hit.last_hit_unix_ms = NOW_U64 - (UNUSED_RULE_WITHOUT_HIT_MS as u64) + 1;
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![recent_hit])),
                "PB-R01"
            )
            .is_none(),
            "one millisecond inside the no-hit window must not fire"
        );

        let mut young = rule("young");
        young.created_unix_ms = NOW_U64 - 20 * 24 * 60 * 60 * 1000;
        young.last_hit_unix_ms = 0;
        assert!(finding(&evaluate_status(&status_with_rules(vec![young])), "PB-R01").is_none());

        let mut temporary = rule("temporary");
        temporary.lifetime = RuleLifetime::Timed { seconds: 3600 };
        temporary.last_hit_unix_ms = 0;
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![temporary])),
                "PB-R01"
            )
            .is_none(),
            "temporary rules implement the card not_when clause"
        );
    }

    #[test]
    fn duplicate_rule_positive_and_negative_scope_tests_are_deterministic() {
        let mut older = rule("duplicate-old");
        older.created_unix_ms = NOW_U64 - 50_000;
        let mut newer = rule("duplicate-new");
        newer.created_unix_ms = NOW_U64 - 40_000;
        let evaluation = evaluate_status(&status_with_rules(vec![older, newer]));
        let duplicate = finding(&evaluation, "PB-R02").expect("exact duplicate fires");
        assert_eq!(duplicate.subject.id, "duplicate-new");
        assert_eq!(
            fact_text(duplicate, "other_rule_name"),
            Some("duplicate-old".into())
        );

        let first = rule("duplicate-a");
        let mut different = rule("duplicate-b");
        different.remote_ports = vec![PortRange::single(444)];
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![first, different])),
                "PB-R02"
            )
            .is_none()
        );

        let first = rule("duplicate-user-a");
        let mut different_user = rule("duplicate-user-b");
        different_user.user = Some("alice".into());
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![first, different_user])),
                "PB-R02"
            )
            .is_none(),
            "different user limits are not exact duplicates"
        );
    }

    fn shadow_pair() -> (FirewallRule, FirewallRule) {
        let mut upper = rule("broad-high");
        upper.priority = RulePriority::High;
        upper.remote_host = None;
        upper.remote_ports.clear();
        upper.protocol = None;
        let mut lower = rule("narrow-normal");
        lower.action = RuleAction::Block;
        (upper, lower)
    }

    #[test]
    fn shadowed_rule_positive_negative_and_temporary_not_when() {
        let (upper, lower) = shadow_pair();
        let evaluation = evaluate_status(&status_with_rules(vec![upper, lower]));
        let shadowed = finding(&evaluation, "PB-R03").expect("proven covering rule shadows");
        assert_eq!(shadowed.subject.id, "narrow-normal");
        assert_eq!(
            fact_text(shadowed, "shadow_rule_name"),
            Some("broad-high".into())
        );

        let (mut upper, lower) = shadow_pair();
        upper.lifetime = RuleLifetime::Timed { seconds: 86_400 };
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![upper, lower])),
                "PB-R03"
            )
            .is_none(),
            "temporary upper rules are conservatively excluded because exact remaining expiry is unavailable"
        );

        let (mut upper, lower) = shadow_pair();
        upper.remote_ports = vec![PortRange::single(80)];
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![upper, lower])),
                "PB-R03"
            )
            .is_none(),
            "a partial port overlap is not proof of shadowing"
        );
    }

    #[test]
    fn allow_any_positive_and_narrow_negative() {
        let mut broad = rule("allow-any");
        broad.remote_host = None;
        broad.remote_ports.clear();
        broad.protocol = None;
        let evaluation = evaluate_status(&status_with_rules(vec![broad]));
        let allow_any = finding(&evaluation, "PB-R04").expect("unrestricted allow fires");
        assert_eq!(fact_text(allow_any, "direction"), Some("outgoing".into()));

        let narrow = rule("narrow");
        assert!(finding(&evaluate_status(&status_with_rules(vec![narrow])), "PB-R04").is_none());

        let mut protocol_limited = rule("protocol-limited-any");
        protocol_limited.remote_host = None;
        protocol_limited.remote_ports.clear();
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![protocol_limited])),
                "PB-R04"
            )
            .is_none(),
            "a protocol restriction means the rule does not allow all traffic"
        );
    }

    #[test]
    fn inbound_open_positive_and_source_or_interface_limits_are_negative() {
        let mut open = rule("open-inbound");
        open.direction = RuleDirection::Inbound;
        open.remote_host = None;
        open.remote_ports = vec![PortRange::single(22)];
        let evaluation = evaluate_status(&status_with_rules(vec![open]));
        let inbound = finding(&evaluation, "PB-R05").expect("open inbound port fires");
        assert_eq!(fact_text(inbound, "port"), Some("22".into()));
        assert_eq!(fact_text(inbound, "protocol"), Some("tcp".into()));

        let mut limited = rule("limited-inbound");
        limited.direction = RuleDirection::Inbound;
        limited.remote_host = Some("192.0.2.10".into());
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![limited])),
                "PB-R05"
            )
            .is_none()
        );

        let mut interface_limited = rule("interface-inbound");
        interface_limited.direction = RuleDirection::Inbound;
        interface_limited.remote_host = None;
        interface_limited.interface = Some("lan0".into());
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![interface_limited])),
                "PB-R05"
            )
            .is_none()
        );
    }

    #[test]
    fn default_allow_policy_positive_negative_and_dismissal_not_when() {
        let mut status = status_with_rules(Vec::new());
        status.input_policy = "allow_all".into();
        status.mode = "silent_allow".into();
        let evaluation = evaluate_status(&status);
        assert_eq!(
            evaluation
                .findings
                .iter()
                .filter(|finding| finding.kind.as_str() == "PB-R06")
                .count(),
            2
        );

        let outbound = evaluation
            .findings
            .iter()
            .find(|finding| finding.subject.id == "firewall.default.outbound")
            .expect("outbound default finding exists");
        let dismissal = AssistantDismissal {
            finding_key: outbound.stable_key(),
            scope: DismissalScope::ThirtyDays,
            until: Some((NOW / 1000) + 60),
        };
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let suppressed = evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                dismissals: Some(&[dismissal]),
                ..RulesPolicyContext::default()
            },
        );
        assert!(!suppressed.findings.iter().any(|finding| {
            finding.kind.as_str() == "PB-R06" && finding.subject.id == "firewall.default.outbound"
        }));

        for inactive_until in [Some((NOW / 1000) - 1), None] {
            let inactive = AssistantDismissal {
                finding_key: outbound.stable_key(),
                scope: DismissalScope::ThirtyDays,
                until: inactive_until,
            };
            let unsuppressed = evaluate_rules_policy(
                &snapshot,
                RulesPolicyContext {
                    dismissals: Some(std::slice::from_ref(&inactive)),
                    ..RulesPolicyContext::default()
                },
            );
            assert!(
                unsuppressed.findings.iter().any(|finding| {
                    finding.kind.as_str() == "PB-R06"
                        && finding.subject.id == "firewall.default.outbound"
                }),
                "expired or timestamp-less thirty-day dismissals must not suppress forever"
            );
        }

        status.input_policy = "drop".into();
        status.mode = "silent_deny".into();
        assert!(finding(&evaluate_status(&status), "PB-R06").is_none());
    }

    #[test]
    fn priority_conflict_positive_negative_and_exact_scope() {
        let allow = rule("conflict-allow");
        let mut block = rule("conflict-block");
        block.action = RuleAction::Block;
        let evaluation = evaluate_status(&status_with_rules(vec![allow, block]));
        let conflict = finding(&evaluation, "PB-R10").expect("opposite equal-priority rules fire");
        assert_eq!(conflict.severity, Severity::Medium);

        let allow = rule("same-action-a");
        let mut high = rule("same-action-b");
        high.action = RuleAction::Block;
        high.priority = RulePriority::High;
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![allow, high])),
                "PB-R10"
            )
            .is_none(),
            "different priorities are ordered rather than conflicting"
        );
    }

    #[test]
    fn rule_without_note_age_boundary_and_builtin_not_when() {
        let mut no_note = rule("no-note");
        no_note.note.clear();
        no_note.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64);
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![no_note])),
                "PB-R11"
            )
            .is_some(),
            "exact seven-day threshold fires"
        );

        let mut young = rule("young-no-note");
        young.note.clear();
        young.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64) + 1;
        assert!(finding(&evaluate_status(&status_with_rules(vec![young])), "PB-R11").is_none());

        let mut builtin = rule("builtin-catalog-rule");
        builtin.note.clear();
        builtin.created_unix_ms = NOW_U64 - (RULE_WITHOUT_NOTE_MIN_AGE_MS as u64);
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![builtin])),
                "PB-R11"
            )
            .is_none(),
            "built-in catalog rules are suppressed by the not_when clause"
        );
    }

    #[test]
    fn ungrouped_rule_count_boundary() {
        let make_rules = |count: usize| {
            (0..count)
                .map(|index| {
                    let mut item = rule(&format!("ungrouped-{index}"));
                    item.group.clear();
                    item.remote_host = Some(format!("host{index}.example"));
                    item
                })
                .collect::<Vec<_>>()
        };
        assert!(
            finding(
                &evaluate_status(&status_with_rules(make_rules(10))),
                "PB-R12"
            )
            .is_none()
        );
        let evaluation = evaluate_status(&status_with_rules(make_rules(11)));
        let ungrouped =
            finding(&evaluation, "PB-R12").expect("more than ten ungrouped rules fires");
        assert_eq!(fact_text(ungrouped, "count"), Some("11".into()));

        let status = status_with_rules(make_rules(11));
        let mut snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let truncated_key =
            FactKey::new("firewall.status.rule_rows_truncated").expect("valid truncation fact key");
        for fact in &mut snapshot.facts {
            if fact.key == truncated_key {
                fact.value = FactValue::Integer(1);
            }
        }
        let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
        assert!(
            finding(&truncated, "PB-R12").is_none(),
            "a truncated rule inventory cannot prove the exact ungrouped count variable"
        );
    }

    #[test]
    fn ungrouped_not_when_requires_no_groups_and_persistent_dismissal() {
        let make_rules = || {
            (0..11)
                .map(|index| {
                    let mut item = rule(&format!("dismissed-ungrouped-{index}"));
                    item.group.clear();
                    item.remote_host = Some(format!("dismissed-host{index}.example"));
                    item
                })
                .collect::<Vec<_>>()
        };
        let dismissal = AssistantDismissal {
            finding_key: StableKey::from_canonical("PB-R12|system|firewall.ungrouped_rules")
                .expect("valid stable key"),
            scope: DismissalScope::ThirtyDays,
            until: Some((NOW / 1000) + 60),
        };

        let with_groups = status_with_rules(make_rules());
        assert!(
            finding(
                &evaluate_status_with_dismissals(&with_groups, std::slice::from_ref(&dismissal)),
                "PB-R12"
            )
            .is_some(),
            "a dismissal alone does not suppress while the user has groups"
        );

        let mut without_groups = status_with_rules(make_rules());
        without_groups.rule_groups.clear();
        assert!(
            finding(
                &evaluate_status_with_dismissals(&without_groups, std::slice::from_ref(&dismissal)),
                "PB-R12"
            )
            .is_none(),
            "the exact not_when clause suppresses only with no groups plus an active dismissal"
        );

        let once = AssistantDismissal {
            scope: DismissalScope::Once,
            until: None,
            ..dismissal
        };
        assert!(
            finding(
                &evaluate_status_with_dismissals(&without_groups, std::slice::from_ref(&once)),
                "PB-R12"
            )
            .is_some(),
            "once-dismissal occurrence consumption is workflow state and is not reused forever"
        );
    }

    #[test]
    fn broad_port_threshold_and_narrow_not_when() {
        let mut broad = rule("broad-ports");
        broad.remote_ports = vec![PortRange {
            start: 1,
            end: 1001,
        }];
        let evaluation = evaluate_status(&status_with_rules(vec![broad]));
        let broad_finding =
            finding(&evaluation, "PB-R13").expect("1001 ports exceed the threshold");
        assert_eq!(
            fact_text(broad_finding, "port_range"),
            Some("1-1001".into())
        );

        let mut boundary = rule("boundary-ports");
        boundary.remote_ports = vec![PortRange {
            start: 1,
            end: 1000,
        }];
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![boundary])),
                "PB-R13"
            )
            .is_none(),
            "exactly 1000 ports does not exceed the over-1000 threshold"
        );

        let mut narrow = rule("narrow-broad-ports");
        narrow.remote_ports = vec![PortRange {
            start: 1,
            end: 2000,
        }];
        narrow.program = Some("/usr/bin/example".into());
        assert!(
            finding(&evaluate_status(&status_with_rules(vec![narrow])), "PB-R13").is_none(),
            "one app plus one destination implements the not_when clause"
        );

        let mut wildcard_destination = rule("wildcard-broad-ports");
        wildcard_destination.remote_ports = vec![PortRange {
            start: 1,
            end: 2000,
        }];
        wildcard_destination.program = Some("/usr/bin/example".into());
        wildcard_destination.remote_host = Some("*.example.com".into());
        assert!(
            finding(
                &evaluate_status(&status_with_rules(vec![wildcard_destination])),
                "PB-R13"
            )
            .is_some(),
            "a wildcard destination is not the single-destination not_when case"
        );
    }

    fn forwarded_status(device_rules: Vec<ForwardedDeviceRule>) -> FirewallDaemonStatus {
        let mut status = status_with_rules(Vec::new());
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

    #[test]
    fn forwarded_device_without_rules_positive_covered_negative_and_forwarding_not_when() {
        let evaluation = evaluate_status(&forwarded_status(Vec::new()));
        let unmanaged = finding(&evaluation, "PB-R15").expect("uncovered forwarded address fires");
        assert_eq!(
            fact_text(unmanaged, "device_name"),
            Some("192.168.1.20".into())
        );

        let status = forwarded_status(Vec::new());
        let mut snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let truncated_key = FactKey::new("firewall.status.forwarded_rule_rows_truncated")
            .expect("valid truncation fact key");
        for fact in &mut snapshot.facts {
            if fact.key == truncated_key {
                fact.value = FactValue::Integer(1);
            }
        }
        let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
        assert!(
            finding(&truncated, "PB-R15").is_none(),
            "a truncated forwarded-rule inventory cannot prove that no device rule exists"
        );

        let covered_rule = ForwardedDeviceRule {
            id: "device-rule".into(),
            device_ips: vec!["192.168.1.20".into()],
            enabled: true,
            expiry: ForwardedDeviceRuleExpiry::Never,
            ..ForwardedDeviceRule::default()
        };
        assert!(
            finding(
                &evaluate_status(&forwarded_status(vec![covered_rule])),
                "PB-R15"
            )
            .is_none(),
            "an enabled exact-IP device rule covers the observed source"
        );

        let mut off = forwarded_status(Vec::new());
        off.forwarding.enabled = false;
        assert!(
            finding(&evaluate_status(&off), "PB-R15").is_none(),
            "forwarding off implements the card not_when clause"
        );
    }

    #[test]
    fn evaluation_is_repeatable_and_preserves_prior_first_seen() {
        let mut unused = rule("old-unused");
        unused.last_hit_unix_ms = 0;
        let status = status_with_rules(vec![unused]);
        let first = evaluate_status(&status);
        let second = evaluate_status(&status);
        assert_eq!(first, second);

        let unused_finding = finding(&first, "PB-R01").expect("unused finding exists");
        let prior_seen = UnixMillis(1234);
        let prior = BTreeMap::from([(unused_finding.stable_key(), prior_seen)]);
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let with_prior = evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                prior_first_seen: Some(&prior),
                ..RulesPolicyContext::default()
            },
        );
        assert_eq!(
            finding(&with_prior, "PB-R01")
                .expect("finding remains")
                .first_seen,
            prior_seen
        );
    }

    fn batch2_system_status() -> FirewallDaemonStatus {
        let mut status = status_with_rules(Vec::new());
        status.backend = "linux-nftables".into();
        status.rule_groups.clear();
        status
    }

    #[test]
    fn batch2_firewall_system_state_positive_and_negative_cases() {
        let clean = batch2_system_status();
        let clean_evaluation = evaluate_status(&clean);
        for kind in [
            "PB-R17", "PB-R18", "PB-R19", "PB-R20", "PB-R21", "PB-R22", "PB-R23", "PB-R24",
            "PB-R25", "PB-R26", "PB-R27", "PB-R28",
        ] {
            assert!(
                finding(&clean_evaluation, kind).is_none(),
                "clean firewall baseline unexpectedly fired {kind}"
            );
        }

        let mut inactive = batch2_system_status();
        inactive.active = false;
        let inactive_evaluation = evaluate_status(&inactive);
        let backend =
            finding(&inactive_evaluation, "PB-R17").expect("enabled inactive firewall fires");
        assert_eq!(fact_text(backend, "backend"), Some("linux-nftables".into()));

        let mut warning = batch2_system_status();
        warning.warnings = vec!["backend table missing".into()];
        let warning_evaluation = evaluate_status(&warning);
        assert!(finding(&warning_evaluation, "PB-R18").is_some());

        let mut error = batch2_system_status();
        error.last_error = "apply failed".into();
        let error_evaluation = evaluate_status(&error);
        let error_finding = finding(&error_evaluation, "PB-R19").expect("last error fires");
        assert_eq!(
            fact_text(error_finding, "error"),
            Some("apply failed".into())
        );

        let mut fail_open = batch2_system_status();
        fail_open.prompt_fail_open = true;
        assert!(finding(&evaluate_status(&fail_open), "PB-R20").is_some());

        let mut threat_inactive = batch2_system_status();
        threat_inactive.threat_firewall_enabled = true;
        threat_inactive.threat_firewall_active = false;
        assert!(finding(&evaluate_status(&threat_inactive), "PB-R21").is_some());

        let mut threat_empty = batch2_system_status();
        threat_empty.threat_firewall_enabled = true;
        threat_empty.threat_firewall_active = true;
        threat_empty.threat_firewall_indicators = 0;
        assert!(finding(&evaluate_status(&threat_empty), "PB-R22").is_some());
        threat_empty.threat_firewall_indicators = 1;
        assert!(finding(&evaluate_status(&threat_empty), "PB-R22").is_none());

        let mut bypass_inactive = batch2_system_status();
        bypass_inactive.dns_bypass_enabled = true;
        bypass_inactive.dns_bypass_active = false;
        assert!(finding(&evaluate_status(&bypass_inactive), "PB-R23").is_some());
        bypass_inactive.dns_bypass_active = true;
        assert!(finding(&evaluate_status(&bypass_inactive), "PB-R23").is_none());

        let mut public_doh = batch2_system_status();
        public_doh.dns_bypass.enabled = true;
        public_doh.dns_bypass.block_public_doh = false;
        assert!(finding(&evaluate_status(&public_doh), "PB-R24").is_some());
        public_doh.dns_bypass.block_public_doh = true;
        assert!(finding(&evaluate_status(&public_doh), "PB-R24").is_none());

        let mut forwarding_accept = batch2_system_status();
        forwarding_accept.forwarding.enabled = true;
        forwarding_accept.forwarding.policy = ForwardingPolicy::Accept;
        assert!(finding(&evaluate_status(&forwarding_accept), "PB-R25").is_some());
        forwarding_accept.forwarding.policy = ForwardingPolicy::Drop;
        assert!(finding(&evaluate_status(&forwarding_accept), "PB-R25").is_none());

        let mut forwarding_unavailable = batch2_system_status();
        forwarding_unavailable.forwarding.enabled = true;
        forwarding_unavailable.forwarding_traffic.available = false;
        assert!(finding(&evaluate_status(&forwarding_unavailable), "PB-R26").is_some());
        forwarding_unavailable.forwarding_traffic.available = true;
        assert!(finding(&evaluate_status(&forwarding_unavailable), "PB-R26").is_none());

        let mut forwarding_full = batch2_system_status();
        forwarding_full.forwarding_traffic.top_talker_set_full = true;
        forwarding_full.forwarding_traffic.tracked_devices = 1024;
        let full_evaluation = evaluate_status(&forwarding_full);
        let full = finding(&full_evaluation, "PB-R27").expect("full forwarded evidence fires");
        assert_eq!(
            fact_text(full, "retained_forwarded_source_count"),
            Some("1024".into())
        );

        let mut large = batch2_system_status();
        large.rule_count = 200;
        let large_evaluation = evaluate_status(&large);
        let large_finding = finding(&large_evaluation, "PB-R28").expect("200 rules fire");
        assert_eq!(
            fact_text(large_finding, "firewall_rule_count"),
            Some("200".into())
        );
        large.rule_count = 199;
        assert!(finding(&evaluate_status(&large), "PB-R28").is_none());
    }

    fn assert_rule_card_positive_negative(
        kind: &str,
        positive: FirewallRule,
        negative: FirewallRule,
    ) {
        let positive_evaluation = evaluate_status(&status_with_rules(vec![positive]));
        let positive_finding = finding(&positive_evaluation, kind)
            .unwrap_or_else(|| panic!("positive fixture must fire {kind}"));
        assert!(
            fact_text(positive_finding, "rule_id").is_some(),
            "{kind} must carry the rule editor key"
        );
        let negative_evaluation = evaluate_status(&status_with_rules(vec![negative]));
        assert!(
            finding(&negative_evaluation, kind).is_none(),
            "negative fixture must not fire {kind}"
        );
    }

    #[test]
    fn batch2_rule_lifetime_and_traffic_hygiene_cases() {
        let mut disabled_with_hits = rule("disabled-with-hits");
        disabled_with_hits.enabled = false;
        disabled_with_hits.hit_count = 4;
        disabled_with_hits.created_unix_ms = NOW_U64 - DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS as u64;
        let mut enabled_with_hits = disabled_with_hits.clone();
        enabled_with_hits.id = "enabled-with-hits".into();
        enabled_with_hits.enabled = true;
        assert_rule_card_positive_negative("PB-R29", disabled_with_hits, enabled_with_hits);

        let mut long_temporary = rule("long-temporary");
        long_temporary.lifetime = RuleLifetime::Timed {
            seconds: VERY_LONG_TEMPORARY_RULE_SECONDS as u64 + 1,
        };
        let mut boundary_temporary = long_temporary.clone();
        boundary_temporary.id = "boundary-temporary".into();
        boundary_temporary.lifetime = RuleLifetime::Timed {
            seconds: VERY_LONG_TEMPORARY_RULE_SECONDS as u64,
        };
        assert_rule_card_positive_negative("PB-R38", long_temporary, boundary_temporary);

        let mut until_reboot = rule("until-reboot-inbound");
        until_reboot.direction = RuleDirection::Inbound;
        until_reboot.lifetime = RuleLifetime::UntilReboot;
        let mut permanent_inbound = until_reboot.clone();
        permanent_inbound.id = "permanent-inbound".into();
        permanent_inbound.lifetime = RuleLifetime::Permanent;
        assert_rule_card_positive_negative("PB-R39", until_reboot, permanent_inbound);

        let mut old_once = rule("old-once");
        old_once.lifetime = RuleLifetime::Once;
        old_once.created_unix_ms = NOW_U64 - OLD_ONCE_RULE_MIN_AGE_MS as u64;
        old_once.hit_count = 0;
        old_once.lifetime_hit_baseline = 0;
        let mut consumed_once = old_once.clone();
        consumed_once.id = "consumed-once".into();
        consumed_once.hit_count = 1;
        assert_rule_card_positive_negative("PB-R40", old_once, consumed_once);
    }

    #[test]
    fn batch2_rule_scope_application_and_note_hygiene_cases() {
        let mut inbound_no_note = rule("inbound-no-note");
        inbound_no_note.direction = RuleDirection::Inbound;
        inbound_no_note.note.clear();
        inbound_no_note.created_unix_ms = NOW_U64 - RULE_WITHOUT_NOTE_MIN_AGE_MS as u64;
        let mut inbound_with_note = inbound_no_note.clone();
        inbound_with_note.id = "inbound-with-note".into();
        inbound_with_note.note = "documented".into();
        assert_rule_card_positive_negative("PB-R30", inbound_no_note, inbound_with_note);

        let mut unpinned_program = rule("unpinned-program");
        unpinned_program.program = Some("/usr/bin/example".into());
        unpinned_program.program_sha256 = None;
        let mut pinned_program = unpinned_program.clone();
        pinned_program.id = "pinned-program".into();
        pinned_program.program_sha256 = Some("a".repeat(64));
        assert_rule_card_positive_negative("PB-R31", unpinned_program, pinned_program);

        let mut unpinned_script = rule("unpinned-script");
        unpinned_script.program = Some("/usr/bin/python3".into());
        unpinned_script.program_sha256 = Some("b".repeat(64));
        unpinned_script.program_script = Some("/home/user/script.py".into());
        unpinned_script.program_script_sha256 = None;
        let mut pinned_script = unpinned_script.clone();
        pinned_script.id = "pinned-script".into();
        pinned_script.program_script_sha256 = Some("c".repeat(64));
        assert_rule_card_positive_negative("PB-R32", unpinned_script, pinned_script);

        let mut broad_prompt = rule("broad-prompt");
        broad_prompt.action = RuleAction::Prompt;
        broad_prompt.remote_host = None;
        broad_prompt.remote_ports.clear();
        broad_prompt.remote_port = None;
        let mut narrow_prompt = broad_prompt.clone();
        narrow_prompt.id = "narrow-prompt".into();
        narrow_prompt.remote_host = Some("example.com".into());
        assert_rule_card_positive_negative("PB-R33", broad_prompt, narrow_prompt);

        let mut broad_reject = rule("broad-reject");
        broad_reject.action = RuleAction::Reject;
        broad_reject.remote_ports = vec![PortRange {
            start: 1,
            end: 1000,
        }];
        let mut narrower_reject = broad_reject.clone();
        narrower_reject.id = "narrower-reject".into();
        narrower_reject.remote_ports = vec![PortRange { start: 1, end: 999 }];
        assert_rule_card_positive_negative("PB-R34", broad_reject, narrower_reject);
        let mut unrestricted_reject = rule("unrestricted-reject");
        unrestricted_reject.action = RuleAction::Reject;
        unrestricted_reject.remote_host = None;
        unrestricted_reject.remote_ports.clear();
        unrestricted_reject.remote_port = None;
        let unrestricted_evaluation =
            evaluate_status(&status_with_rules(vec![unrestricted_reject]));
        let unrestricted_finding = finding(&unrestricted_evaluation, "PB-R34")
            .expect("an unrestricted reject covers every port");
        assert_eq!(
            fact_text(unrestricted_finding, "port_range"),
            Some("all ports".into())
        );

        let mut many_inbound_ports = rule("many-inbound-ports");
        many_inbound_ports.direction = RuleDirection::Inbound;
        many_inbound_ports.remote_ports = vec![PortRange { start: 1, end: 100 }];
        let mut fewer_inbound_ports = many_inbound_ports.clone();
        fewer_inbound_ports.id = "fewer-inbound-ports".into();
        fewer_inbound_ports.remote_ports = vec![PortRange { start: 1, end: 99 }];
        assert_rule_card_positive_negative("PB-R35", many_inbound_ports, fewer_inbound_ports);
        let mut unrestricted_inbound = rule("unrestricted-inbound-allow");
        unrestricted_inbound.direction = RuleDirection::Inbound;
        unrestricted_inbound.remote_host = None;
        unrestricted_inbound.remote_ports.clear();
        unrestricted_inbound.remote_port = None;
        let unrestricted_inbound_evaluation =
            evaluate_status(&status_with_rules(vec![unrestricted_inbound]));
        let unrestricted_inbound_finding = finding(&unrestricted_inbound_evaluation, "PB-R35")
            .expect("an unrestricted inbound allow covers every port");
        assert_eq!(
            fact_text(unrestricted_inbound_finding, "inbound_open_port_count"),
            Some("65535".into())
        );

        let mut every_protocol = rule("every-protocol-inbound");
        every_protocol.direction = RuleDirection::Inbound;
        every_protocol.protocol = None;
        let mut tcp_only = every_protocol.clone();
        tcp_only.id = "tcp-only-inbound".into();
        tcp_only.protocol = Some("tcp".into());
        assert_rule_card_positive_negative("PB-R36", every_protocol, tcp_only);

        let mut every_user = rule("every-user-outbound");
        every_user.direction = RuleDirection::Outbound;
        every_user.user = None;
        let mut one_user = every_user.clone();
        one_user.id = "one-user-outbound".into();
        one_user.user = Some("alice".into());
        assert_rule_card_positive_negative("PB-R37", every_user, one_user);
    }

    #[test]
    fn batch2_rule_group_hygiene_positive_negative_and_complete_inventory_gate() {
        let member = rule("member-in-disabled-group");
        let mut disabled_group_status = status_with_rules(vec![member.clone()]);
        disabled_group_status.rule_groups[0].enabled = false;
        let disabled_evaluation = evaluate_status(&disabled_group_status);
        let in_disabled =
            finding(&disabled_evaluation, "PB-R41").expect("enabled rule in disabled group fires");
        assert_eq!(fact_text(in_disabled, "group"), Some("User rules".into()));
        assert!(
            finding(&evaluate_status(&status_with_rules(vec![member])), "PB-R41").is_none(),
            "the enabled-group negative case does not fire"
        );

        let empty_status = status_with_rules(Vec::new());
        let empty_evaluation = evaluate_status(&empty_status);
        let empty_group = finding(&empty_evaluation, "PB-R42").expect("empty custom group fires");
        assert_eq!(fact_text(empty_group, "group"), Some("User rules".into()));

        let mut built_in_empty = status_with_rules(Vec::new());
        built_in_empty.rule_groups[0].built_in = true;
        assert!(
            finding(&evaluate_status(&built_in_empty), "PB-R42").is_none(),
            "built-in empty groups are explicitly excluded"
        );

        let rules = (0..5)
            .map(|index| {
                let mut item = rule(&format!("busy-{index}"));
                item.remote_host = Some(format!("busy{index}.example"));
                item
            })
            .collect::<Vec<_>>();
        let busy_evaluation = evaluate_status(&status_with_rules(rules));
        let busy = finding(&busy_evaluation, "PB-R43").expect("five undocumented members fire");
        assert_eq!(fact_text(busy, "group_rule_count"), Some("5".into()));

        let mut documented_status = status_with_rules(
            (0..5)
                .map(|index| {
                    let mut item = rule(&format!("documented-busy-{index}"));
                    item.remote_host = Some(format!("documented{index}.example"));
                    item
                })
                .collect(),
        );
        documented_status.rule_groups[0].note = "documented group".into();
        assert!(
            finding(&evaluate_status(&documented_status), "PB-R43").is_none(),
            "a group note suppresses the busy-group card"
        );

        let truncated_status = status_with_rules(
            (0..5)
                .map(|index| {
                    let mut item = rule(&format!("truncated-busy-{index}"));
                    item.remote_host = Some(format!("truncated-busy{index}.example"));
                    item
                })
                .collect(),
        );
        let mut snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(&truncated_status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let truncated_key =
            FactKey::new("firewall.status.rule_rows_truncated").expect("valid truncation fact key");
        for fact in &mut snapshot.facts {
            if fact.key == truncated_key {
                fact.value = FactValue::Integer(1);
            }
        }
        let truncated = evaluate_rules_policy(&snapshot, RulesPolicyContext::default());
        assert!(
            finding(&truncated, "PB-R43").is_some(),
            "five collected members are a valid lower bound even when the remaining rule rows are truncated"
        );
    }

    fn forwarded_rule(id: &str) -> ForwardedDeviceRule {
        ForwardedDeviceRule {
            id: id.into(),
            device_ref: "device-ref".into(),
            label: "Test device".into(),
            device_mac: None,
            device_ips: vec!["192.168.1.20".into()],
            match_by: ForwardedDeviceMatchBy::Ip,
            direction: ForwardedDeviceRuleDirection::From,
            action: ForwardedDeviceRuleAction::Allow,
            destination: Some("192.0.2.0/24".into()),
            protocol: Some("tcp".into()),
            remote_ports: vec![PortRange::single(443)],
            expiry: ForwardedDeviceRuleExpiry::Never,
            enabled: true,
            created_unix_ms: NOW_U64 - 40 * 24 * 60 * 60 * 1000,
            note: "documented".into(),
            hit_count: 1,
            ..ForwardedDeviceRule::default()
        }
    }

    fn forwarded_evaluation(rules: Vec<ForwardedDeviceRule>) -> RulesPolicyEvaluation {
        evaluate_status(&forwarded_status(rules))
    }

    fn assert_forwarded_rule_card(
        kind: &str,
        positive: ForwardedDeviceRule,
        negative: ForwardedDeviceRule,
    ) {
        let positive_evaluation = forwarded_evaluation(vec![positive]);
        let positive_finding = finding(&positive_evaluation, kind)
            .unwrap_or_else(|| panic!("positive forwarded fixture must fire {kind}"));
        assert!(
            fact_text(positive_finding, "address").is_some_and(|value| !value.is_empty()),
            "{kind} must carry the required forwarded-rule address prefill"
        );
        assert!(
            finding(&forwarded_evaluation(vec![negative]), kind).is_none(),
            "negative forwarded fixture must not fire {kind}"
        );
    }

    #[test]
    fn batch2_forwarded_rule_scope_note_and_use_hygiene_cases() {
        let mut unlimited = forwarded_rule("unlimited-forwarded");
        unlimited.destination = None;
        unlimited.remote_ports.clear();
        let limited = forwarded_rule("limited-forwarded");
        assert_forwarded_rule_card("PB-R44", unlimited, limited);

        let mut both_directions = forwarded_rule("both-directions-forwarded");
        both_directions.direction = ForwardedDeviceRuleDirection::Both;
        both_directions.remote_ports.clear();
        let one_direction = forwarded_rule("one-direction-forwarded");
        assert_forwarded_rule_card("PB-R45", both_directions, one_direction);

        let mut without_note = forwarded_rule("forwarded-without-note");
        without_note.note.clear();
        let with_note = forwarded_rule("forwarded-with-note");
        assert_forwarded_rule_card("PB-R46", without_note, with_note);

        let mut unused = forwarded_rule("unused-forwarded");
        unused.hit_count = 0;
        unused.created_unix_ms = NOW_U64 - UNUSED_FORWARDED_RULE_MIN_AGE_MS as u64;
        let used = forwarded_rule("used-forwarded");
        assert_forwarded_rule_card("PB-R47", unused, used);
    }

    fn inventory_device(ip: &str, mac: &str, vendor: &str) -> NetworkDevice {
        NetworkDevice {
            id: format!("mac:{mac}"),
            ipv4_addresses: vec![ip.into()],
            mac: mac.into(),
            vendor: vendor.into(),
            hostname: "device.lan".into(),
            first_seen: NOW / 1000 - 10_000,
            last_seen: NOW / 1000,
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

    fn evaluate_status_with_inventory(
        status: &FirewallDaemonStatus,
        network_inventory: &NetworkInventory,
    ) -> RulesPolicyEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(status),
                network_inventory: Some(network_inventory),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_rules_policy(&snapshot, RulesPolicyContext::default())
    }

    #[test]
    fn batch2_forwarded_identity_positive_negative_and_platform_honesty() {
        let device = inventory_device("192.168.1.20", "02:00:00:00:10:01", "Example Vendor");
        let network_inventory = inventory(vec![device]);
        let mut status = forwarded_status(vec![forwarded_rule("ip-only-forwarded")]);
        status.backend = "linux-nftables".into();
        let evaluation = evaluate_status_with_inventory(&status, &network_inventory);
        let ip_only = finding(&evaluation, "PB-R48")
            .expect("IP-only Linux rule correlated with a MAC inventory row fires");
        assert_eq!(fact_text(ip_only, "mac"), Some("02:00:00:00:10:01".into()));

        let mut disabled_ip_rule = forwarded_rule("disabled-ip-only-forwarded");
        disabled_ip_rule.enabled = false;
        let mut disabled_ip_status = forwarded_status(vec![disabled_ip_rule]);
        disabled_ip_status.backend = "linux-nftables".into();
        assert!(
            finding(
                &evaluate_status_with_inventory(&disabled_ip_status, &network_inventory),
                "PB-R48"
            )
            .is_some(),
            "the approved card does not limit IP-identity hygiene to enabled rules"
        );

        let empty_inventory = inventory(Vec::new());
        assert!(
            finding(
                &evaluate_status_with_inventory(&status, &empty_inventory),
                "PB-R48"
            )
            .is_none(),
            "without inventory correlation there is no MAC upgrade evidence"
        );

        let mut unsupported = forwarded_status(vec![forwarded_rule("ip-only-forwarded")]);
        unsupported.backend = "windows-wfp".into();
        assert!(
            finding(
                &evaluate_status_with_inventory(&unsupported, &network_inventory),
                "PB-R48"
            )
            .is_none(),
            "platforms without MAC enforcement honestly do not offer the MAC upgrade"
        );

        let mut pinned_rule = forwarded_rule("pinned-forwarded");
        pinned_rule.match_by = ForwardedDeviceMatchBy::Mac;
        pinned_rule.device_mac = Some("02:00:00:00:10:01".into());
        let mut pinned_status = forwarded_status(vec![pinned_rule]);
        pinned_status.backend = "linux-nftables".into();
        assert!(
            finding(
                &evaluate_status_with_inventory(&pinned_status, &network_inventory),
                "PB-R48"
            )
            .is_none(),
            "an existing MAC pin is the negative case"
        );

        let private_mac = "02:00:00:00:10:02";
        let private_device = inventory_device("192.168.1.21", private_mac, "Private address");
        let private_inventory = inventory(vec![private_device]);
        let mut private_rule = forwarded_rule("private-mac-forwarded");
        private_rule.device_ips = vec!["192.168.1.21".into()];
        private_rule.match_by = ForwardedDeviceMatchBy::Mac;
        private_rule.device_mac = Some(private_mac.into());
        let mut private_status = forwarded_status(vec![private_rule]);
        private_status.backend = "linux-nftables".into();
        let private_evaluation =
            evaluate_status_with_inventory(&private_status, &private_inventory);
        let private =
            finding(&private_evaluation, "PB-R49").expect("private/randomized MAC evidence fires");
        assert_eq!(fact_text(private, "mac"), Some(private_mac.into()));

        let mut disabled_private_rule = forwarded_rule("disabled-private-mac-forwarded");
        disabled_private_rule.enabled = false;
        disabled_private_rule.device_ips = vec!["192.168.1.21".into()];
        disabled_private_rule.match_by = ForwardedDeviceMatchBy::Mac;
        disabled_private_rule.device_mac = Some(private_mac.into());
        let mut disabled_private_status = forwarded_status(vec![disabled_private_rule]);
        disabled_private_status.backend = "linux-nftables".into();
        assert!(
            finding(
                &evaluate_status_with_inventory(&disabled_private_status, &private_inventory),
                "PB-R49"
            )
            .is_some(),
            "the approved card does not limit randomized-MAC hygiene to enabled rules"
        );

        let stable_device = inventory_device("192.168.1.21", private_mac, "Example Vendor");
        let stable_inventory = inventory(vec![stable_device]);
        assert!(
            finding(
                &evaluate_status_with_inventory(&private_status, &stable_inventory),
                "PB-R49"
            )
            .is_none(),
            "meaningful non-private vendor evidence does not fire"
        );
    }

    #[test]
    fn batch2_duplicate_forwarded_rules_exact_positive_and_shape_negative() {
        let first = forwarded_rule("duplicate-forwarded-first");
        let mut second = forwarded_rule("duplicate-forwarded-second");
        second.created_unix_ms = first.created_unix_ms + 1;
        let evaluation = forwarded_evaluation(vec![first, second]);
        let duplicate = finding(&evaluation, "PB-R50").expect("exact duplicate pair fires");
        assert_eq!(
            fact_text(duplicate, "other_rule_id"),
            Some("duplicate-forwarded-first".into())
        );
        assert!(fact_text(duplicate, "address").is_some());

        let first = forwarded_rule("unique-forwarded-first");
        let mut different = forwarded_rule("unique-forwarded-second");
        different.remote_ports = vec![PortRange::single(444)];
        assert!(
            finding(&forwarded_evaluation(vec![first, different]), "PB-R50").is_none(),
            "a different port shape is not an exact duplicate"
        );

        let first = forwarded_rule("disabled-duplicate-first");
        let mut disabled = forwarded_rule("disabled-duplicate-second");
        disabled.enabled = false;
        assert!(
            finding(&forwarded_evaluation(vec![first, disabled]), "PB-R50").is_none(),
            "a disabled duplicate does not fire"
        );
    }

    fn status_row(
        ts_ms: i64,
        source: StatusHistorySource,
        subject: &str,
        state: StatusHistoryState,
        reason: StatusReasonCode,
    ) -> StatusHistoryRow {
        StatusHistoryRow {
            ts_ms,
            source,
            subject: subject.into(),
            state,
            reason_code: reason,
            detail_int: None,
        }
    }

    fn evaluate_status_history_rows(
        rows: Vec<StatusHistoryRow>,
        uptime_ms: u64,
        sensitivity: AssistantSensitivity,
    ) -> RulesPolicyEvaluation {
        let history = status_history_snapshot_for_test(rows);
        let snapshot = collect_facts(
            FactCollectorInput {
                status_history: Some(&history),
                app_uptime_ms: Some(uptime_ms),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                sensitivity,
                ..RulesPolicyContext::default()
            },
        )
    }

    #[test]
    fn r07_firewall_off_positive_boundary_missing_startup_and_sensitivity() {
        let row = |ts| {
            status_row(
                ts,
                StatusHistorySource::FirewallEnabled,
                "",
                StatusHistoryState::Off,
                StatusReasonCode::Observed,
            )
        };
        let evaluation = evaluate_status_history_rows(
            vec![row(NOW - FIREWALL_OFF_DURATION_MS)],
            120_000,
            AssistantSensitivity::Normal,
        );
        let fires = finding(&evaluation, "PB-R07").expect("exactly ten minutes off fires");
        assert!(fact_text(fires, "since").is_some());

        for (offset, uptime, sensitivity, label) in [
            (
                FIREWALL_OFF_DURATION_MS - 1,
                120_000,
                AssistantSensitivity::Normal,
                "one millisecond below the boundary does not fire",
            ),
            (
                FIREWALL_OFF_DURATION_MS,
                30_000,
                AssistantSensitivity::Normal,
                "the startup grace suppresses the finding",
            ),
            (
                FIREWALL_OFF_DURATION_MS,
                120_000,
                AssistantSensitivity::Low,
                "Low sensitivity doubles the off duration to twenty minutes",
            ),
        ] {
            assert!(
                finding(
                    &evaluate_status_history_rows(vec![row(NOW - offset)], uptime, sensitivity),
                    "PB-R07"
                )
                .is_none(),
                "{label}"
            );
        }

        let high = evaluate_status_history_rows(
            vec![row(NOW - FIREWALL_OFF_DURATION_MS / 2)],
            120_000,
            AssistantSensitivity::High,
        );
        assert!(
            finding(&high, "PB-R07").is_some(),
            "High sensitivity halves the off duration to five minutes"
        );
        assert!(
            finding(
                &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
                "PB-R07"
            )
            .is_none(),
            "missing status-history facts do not guess a firewall-off duration"
        );
    }

    #[test]
    fn r08_daemon_unreachable_positive_boundary_missing_startup_and_sensitivity() {
        let row = |ts| {
            status_row(
                ts,
                StatusHistorySource::DaemonReachable,
                "",
                StatusHistoryState::Fail,
                StatusReasonCode::IpcError,
            )
        };
        let evaluation = evaluate_status_history_rows(
            vec![row(NOW - DAEMON_UNREACHABLE_DURATION_MS)],
            120_000,
            AssistantSensitivity::Normal,
        );
        let fires = finding(&evaluation, "PB-R08").expect("exactly five minutes unreachable fires");
        assert!(fact_text(fires, "since").is_some());

        for (offset, uptime, sensitivity, label) in [
            (
                DAEMON_UNREACHABLE_DURATION_MS - 1,
                120_000,
                AssistantSensitivity::Normal,
                "one millisecond below the boundary does not fire",
            ),
            (
                DAEMON_UNREACHABLE_DURATION_MS,
                SERVICE_CONNECT_STARTUP_GRACE_MS as u64 - 1,
                AssistantSensitivity::Normal,
                "the card's first-thirty-seconds service-connect grace suppresses it",
            ),
            (
                DAEMON_UNREACHABLE_DURATION_MS,
                120_000,
                AssistantSensitivity::Low,
                "Low sensitivity doubles the unreachable duration to ten minutes",
            ),
        ] {
            assert!(
                finding(
                    &evaluate_status_history_rows(vec![row(NOW - offset)], uptime, sensitivity),
                    "PB-R08"
                )
                .is_none(),
                "{label}"
            );
        }

        let high = evaluate_status_history_rows(
            vec![row(NOW - DAEMON_UNREACHABLE_DURATION_MS / 2)],
            120_000,
            AssistantSensitivity::High,
        );
        assert!(
            finding(&high, "PB-R08").is_some(),
            "High sensitivity halves the unreachable duration"
        );
        assert!(
            finding(
                &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
                "PB-R08"
            )
            .is_none(),
            "missing daemon status history does not guess unreachability"
        );
    }

    #[test]
    fn r09_rule_expiry_positive_boundary_missing_and_sensitivity_window() {
        let row = |id: &str, ts| {
            status_row(
                ts,
                StatusHistorySource::RuleExpiry,
                id,
                StatusHistoryState::Expired,
                StatusReasonCode::LifetimeExpired,
            )
        };
        let evaluation = evaluate_status_history_rows(
            vec![row("temporary-browser", NOW)],
            120_000,
            AssistantSensitivity::Normal,
        );
        let fires = finding(&evaluation, "PB-R09").expect("a rule expiring now fires");
        assert_eq!(fact_text(fires, "count"), Some("1".into()));

        for (ts, sensitivity, label) in [
            (
                NOW - RULE_EXPIRY_WINDOW_MS - 1,
                AssistantSensitivity::Normal,
                "one millisecond outside the normal 24 hour window does not fire",
            ),
            (
                NOW - RULE_EXPIRY_WINDOW_MS,
                AssistantSensitivity::Low,
                "Low sensitivity narrows the recency window to twelve hours",
            ),
        ] {
            assert!(
                finding(
                    &evaluate_status_history_rows(
                        vec![row("temporary-browser", ts)],
                        120_000,
                        sensitivity
                    ),
                    "PB-R09"
                )
                .is_none(),
                "{label}"
            );
        }

        for (ts, sensitivity, label) in [
            (
                NOW - RULE_EXPIRY_WINDOW_MS,
                AssistantSensitivity::Normal,
                "exactly twenty-four hours is inside the boundary",
            ),
            (
                NOW - RULE_EXPIRY_WINDOW_MS - 1,
                AssistantSensitivity::High,
                "High sensitivity widens the recency window to forty-eight hours",
            ),
        ] {
            assert!(
                finding(
                    &evaluate_status_history_rows(
                        vec![row("temporary-browser", ts)],
                        120_000,
                        sensitivity
                    ),
                    "PB-R09"
                )
                .is_some(),
                "{label}"
            );
        }
        assert!(
            finding(
                &evaluate_status_history_rows(Vec::new(), 120_000, AssistantSensitivity::Normal),
                "PB-R09"
            )
            .is_none(),
            "missing expiry history does not invent expired rules"
        );
    }

    #[test]
    fn r09_expiry_set_subject_is_canonical_independent_of_recency_order() {
        let row = |id: &str, ts| {
            status_row(
                ts,
                StatusHistorySource::RuleExpiry,
                id,
                StatusHistoryState::Expired,
                StatusReasonCode::LifetimeExpired,
            )
        };
        let first = evaluate_status_history_rows(
            vec![row("rule-a", NOW - 2_000), row("rule-b", NOW - 1_000)],
            120_000,
            AssistantSensitivity::Normal,
        );
        let second = evaluate_status_history_rows(
            vec![row("rule-a", NOW - 1_000), row("rule-b", NOW - 2_000)],
            120_000,
            AssistantSensitivity::Normal,
        );
        let first = finding(&first, "PB-R09").expect("first expiry set fires");
        let second = finding(&second, "PB-R09").expect("second expiry set fires");
        assert_eq!(
            first.subject.id, second.subject.id,
            "the same expiry set keeps one dismissal identity regardless of event-time ordering"
        );
    }

    fn evaluate_status_with_program_states(
        status: &FirewallDaemonStatus,
        states: Vec<(&str, crate::assistant::ProgramFileState)>,
        sensitivity: AssistantSensitivity,
    ) -> RulesPolicyEvaluation {
        let snapshot = collect_facts(
            FactCollectorInput {
                firewall_status: Some(status),
                ..FactCollectorInput::default()
            },
            UnixMillis(NOW),
        );
        let report = crate::assistant::ProgramPathCheckReport {
            results: states
                .into_iter()
                .map(|(path, state)| (path.to_string(), state))
                .collect(),
            candidate_path_count: 1,
            checked_path_count: 1,
            ..crate::assistant::ProgramPathCheckReport::default()
        };
        let mut facts = snapshot.facts.clone();
        crate::assistant::append_program_file_facts(
            &mut facts,
            &status.rules,
            &report,
            UnixMillis(NOW),
        );
        let snapshot = FactSnapshot::new(
            snapshot.collected_at,
            facts,
            snapshot.unavailable_sources.clone(),
        );
        evaluate_rules_policy(
            &snapshot,
            RulesPolicyContext {
                sensitivity,
                ..RulesPolicyContext::default()
            },
        )
    }

    #[test]
    fn r14_missing_program_positive_negative_missing_fact_and_sensitivity_matrix() {
        let path = "/opt/dt23-missing-app".to_string();
        let mut missing = rule("missing-program");
        missing.program = Some(path.clone());
        let status = status_with_rules(vec![missing]);
        let evaluation = evaluate_status_with_program_states(
            &status,
            vec![(path.as_str(), crate::assistant::ProgramFileState::NotFound)],
            AssistantSensitivity::Normal,
        );
        let r14 = finding(&evaluation, "PB-R14").expect("clean fixed-local not-found fires");
        assert_eq!(r14.severity, Severity::Low);
        assert_eq!(r14.subject.id, "missing-program");
        assert_eq!(fact_text(r14, "rule_name"), Some("missing-program".into()));
        assert_eq!(fact_text(r14, "app_path"), Some(path.clone()));

        for state in [
            crate::assistant::ProgramFileState::Present,
            crate::assistant::ProgramFileState::PermissionDenied,
            crate::assistant::ProgramFileState::Unknown,
            crate::assistant::ProgramFileState::ExcludedStorage,
        ] {
            assert!(
                finding(
                    &evaluate_status_with_program_states(
                        &status,
                        vec![(path.as_str(), state)],
                        AssistantSensitivity::Normal,
                    ),
                    "PB-R14"
                )
                .is_none(),
                "{state:?} is not positive missing-program evidence"
            );
        }

        for sensitivity in [
            AssistantSensitivity::Low,
            AssistantSensitivity::Normal,
            AssistantSensitivity::High,
        ] {
            assert!(
                finding(
                    &evaluate_status_with_program_states(
                        &status,
                        vec![(path.as_str(), crate::assistant::ProgramFileState::NotFound)],
                        sensitivity,
                    ),
                    "PB-R14"
                )
                .is_some(),
                "R14 has no numeric threshold, so sensitivity must not change exact filesystem evidence"
            );
        }

        let unchecked = evaluate_status(&status);
        assert!(
            finding(&unchecked, "PB-R14").is_none(),
            "without review-worker filesystem facts the evaluator remains unavailable rather than guessing"
        );
    }

    #[test]
    fn deferred_inventory_contains_exactly_the_fact_blocked_rule_cards() {
        let deferred = deferred_rules_policy_cards();
        assert_eq!(deferred.len(), 1);
        assert_eq!(
            deferred
                .iter()
                .map(|card| card.playbook_id.as_str())
                .collect::<Vec<_>>(),
            vec!["PB-R16"]
        );
        assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
    }
}
