use super::facts::{FactKey, FactMap, FactSnapshot, FactValue, UnixMillis};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::playbooks::{PlaybookReference, playbook_reference_for_finding};
use super::review::ordered_findings;
use super::store::{AssistantDismissal, DismissalScope};
use super::thresholds::{
    BROAD_PORT_RANGE_THRESHOLD_PORTS, RULE_WITHOUT_NOTE_MIN_AGE_MS, RULES_WITHOUT_GROUP_THRESHOLD,
    UNUSED_RULE_MIN_AGE_MS, UNUSED_RULE_WITHOUT_HIT_MS,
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
}

pub fn deferred_rules_policy_cards() -> Vec<DeferredPolicyCard> {
    [
        (
            "PB-R07",
            &[
                "firewall-disabled transition time",
                "deliberate timed-pause start/end intent",
            ][..],
        ),
        (
            "PB-R08",
            &[
                "daemon-unreachable/error start time",
                "startup-versus-continuing-outage reachability history",
            ][..],
        ),
        (
            "PB-R09",
            &[
                "expired-rule identities and transition times",
                "post-expiry blocked-or-prompt evidence",
            ][..],
        ),
        (
            "PB-R14",
            &[
                "program-path existence evidence",
                "removable/network-drive availability evidence",
            ][..],
        ),
        (
            "PB-R16",
            &["exact service identity for the opened high-risk port"][..],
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
        &mut findings,
    );
    evaluate_duplicate_rules(&rules, snapshot.collected_at, &mut findings);
    evaluate_shadowed_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_allow_any_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_open_inbound_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_default_policy(input_policy, mode, snapshot.collected_at, &mut findings);
    evaluate_priority_conflicts(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_rules_without_notes(&rules, snapshot.collected_at, &mut findings);
    evaluate_ungrouped_rules(
        &rules,
        snapshot.collected_at,
        groups.is_empty(),
        context.dismissals.is_some(),
        rule_inventory_complete,
        &mut findings,
    );
    evaluate_broad_port_rules(&rules, &groups, snapshot.collected_at, &mut findings);
    evaluate_forwarded_devices_without_rules(
        snapshot,
        forwarding_enabled,
        forwarded_set_full,
        forwarded_rule_inventory_complete,
        network_device_inventory_complete,
        &mut findings,
    );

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
    remote_host: Option<String>,
    ports: Vec<PortRange>,
    covered_port_count: i64,
    protocol: Option<String>,
    user: Option<String>,
    interface: Option<String>,
    lifetime: String,
    priority: String,
    precedence_index: i64,
    group: String,
    note: String,
    created_unix_ms: i64,
    hit_count: i64,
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
                priority: text_field(&fields, "priority")
                    .unwrap_or("normal")
                    .to_string(),
                precedence_index: integer_field(&fields, "precedence_index").unwrap_or(i64::MAX),
                group: text_field(&fields, "group").unwrap_or_default().to_string(),
                note: text_field(&fields, "note").unwrap_or_default().to_string(),
                created_unix_ms: integer_field(&fields, "created").unwrap_or(0),
                hit_count: integer_field(&fields, "hit_count").unwrap_or(0),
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
    facts
}

fn evaluate_unused_rules(
    rules: &[CollectedRule],
    now: UnixMillis,
    firewall_enabled: bool,
    firewall_active: bool,
    findings: &mut Vec<Finding>,
) {
    for rule in rules.iter().filter(|rule| rule.is_permanent()) {
        let age_ms = now.0.saturating_sub(rule.created_unix_ms);
        if age_ms < UNUSED_RULE_MIN_AGE_MS {
            continue;
        }
        let without_hit_ms = if rule.last_hit_unix_ms <= 0 {
            age_ms
        } else {
            now.0.saturating_sub(rule.last_hit_unix_ms)
        };
        if without_hit_ms < UNUSED_RULE_WITHOUT_HIT_MS {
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
    findings: &mut Vec<Finding>,
) {
    for rule in rules.iter().filter(|rule| {
        rule.is_permanent()
            && rule.note.trim().is_empty()
            && now.0.saturating_sub(rule.created_unix_ms) >= RULE_WITHOUT_NOTE_MIN_AGE_MS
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
    findings: &mut Vec<Finding>,
) {
    let count = rules
        .iter()
        .filter(|rule| rule.group.trim().is_empty())
        .count();
    if count as i64 <= RULES_WITHOUT_GROUP_THRESHOLD || !rule_inventory_complete {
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
    findings: &mut Vec<Finding>,
) {
    for rule in rules.iter().filter(|rule| {
        effectively_enabled(rule, groups)
            && rule.action == "allow"
            && rule.covered_port_count > BROAD_PORT_RANGE_THRESHOLD_PORTS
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
                addresses,
                id,
            })
        })
        .collect()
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
                    .map(|value| value.to_ascii_lowercase()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::{FactCollectorInput, collect_facts};
    use crate::assistant::store::AssistantDismissal;
    use snm_core::{
        FirewallDaemonStatus, FirewallRule, FirewallRuleGroup, ForwardedDeviceRule,
        ForwardedDeviceRuleExpiry, RuleAction, RuleDirection, RuleLifetime, RulePriority,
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

    #[test]
    fn deferred_inventory_contains_exactly_the_fact_blocked_rule_cards() {
        let deferred = deferred_rules_policy_cards();
        assert_eq!(deferred.len(), 5);
        assert_eq!(
            deferred
                .iter()
                .map(|card| card.playbook_id.as_str())
                .collect::<Vec<_>>(),
            vec!["PB-R07", "PB-R08", "PB-R09", "PB-R14", "PB-R16"]
        );
        assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
    }
}
