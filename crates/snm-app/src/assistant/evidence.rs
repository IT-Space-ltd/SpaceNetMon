use super::facts::{FactKey, FactMap, FactValue};
use super::playbooks::{
    MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION, PlaybookCard, PlaybookConfidenceFactRule,
    PlaybookEvidenceGroup, PlaybookEvidenceStrength,
};
use super::settings::format_bytes;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const UTC_TIME_FORMAT: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceConfidence {
    Low,
    Medium,
    High,
}

impl EvidenceConfidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceFactLine {
    pub fact_id: String,
    pub label: String,
    pub text: String,
    pub present: bool,
    pub rule: Option<PlaybookConfidenceFactRule>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvidencePresentation {
    pub text: String,
    pub confidence: Option<EvidenceConfidence>,
}

pub fn declared_evidence_ids(card: &PlaybookCard) -> &[String] {
    if !card.evidence.is_empty() {
        &card.evidence
    } else if card.schema_version == MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION {
        &card.vars
    } else {
        &[]
    }
}

pub fn infer_legacy_confidence_rule(fact_id: &str) -> PlaybookConfidenceFactRule {
    let group = if is_protocol_fact(fact_id) {
        PlaybookEvidenceGroup::Protocol
    } else if is_destination_fact(fact_id) {
        PlaybookEvidenceGroup::Destination
    } else if is_behaviour_fact(fact_id) {
        PlaybookEvidenceGroup::Behaviour
    } else {
        PlaybookEvidenceGroup::Identity
    };
    let strength = if is_strong_fact(fact_id) {
        PlaybookEvidenceStrength::Strong
    } else {
        PlaybookEvidenceStrength::Weak
    };
    PlaybookConfidenceFactRule { group, strength }
}

fn is_protocol_fact(fact_id: &str) -> bool {
    matches!(
        fact_id,
        "port" | "port_range" | "protocol" | "direction" | "service_name"
    )
}

fn is_destination_fact(fact_id: &str) -> bool {
    matches!(
        fact_id,
        "destination"
            | "domain"
            | "ip"
            | "address"
            | "addresses"
            | "resolver"
            | "inspect_domain"
            | "value"
    )
}

fn is_behaviour_fact(fact_id: &str) -> bool {
    matches!(
        fact_id,
        "attempts"
            | "bad_lines"
            | "blocked_count_24h"
            | "blocked_count_hour"
            | "blocked_percent"
            | "confidence"
            | "count"
            | "days"
            | "encrypted_dns_failure_count"
            | "error"
            | "factor"
            | "firewall_rule_count"
            | "hit_count"
            | "hits"
            | "hours"
            | "minutes"
            | "mode"
            | "new_score"
            | "old_score"
            | "reason"
            | "score"
            | "since"
            | "until"
            | "unavailable_check_count"
            | "upstream_error_count"
            | "warnings"
            | "window_minutes"
    ) || fact_id.ends_with("_count")
        || fact_id.ends_with("_days")
        || fact_id.ends_with("_hours")
        || fact_id.ends_with("_minutes")
        || fact_id.ends_with("_percent")
}

fn is_strong_fact(fact_id: &str) -> bool {
    matches!(
        fact_id,
        "app"
            | "app_path"
            | "destination"
            | "domain"
            | "ip"
            | "address"
            | "addresses"
            | "resolver"
            | "inspect_domain"
            | "mac"
            | "port"
            | "port_range"
            | "protocol"
            | "processes"
            | "since"
            | "until"
            | "value"
    ) || matches!(
        fact_id,
        "attempts"
            | "bad_lines"
            | "blocked_count_24h"
            | "blocked_count_hour"
            | "blocked_percent"
            | "count"
            | "days"
            | "encrypted_dns_failure_count"
            | "firewall_rule_count"
            | "hit_count"
            | "hits"
            | "hours"
            | "minutes"
            | "unavailable_check_count"
            | "upstream_error_count"
            | "window_minutes"
    ) || fact_id.ends_with("_count")
        || fact_id.ends_with("_days")
        || fact_id.ends_with("_hours")
        || fact_id.ends_with("_minutes")
        || fact_id.ends_with("_percent")
}

fn confidence_rule_for(card: &PlaybookCard, fact_id: &str) -> Option<PlaybookConfidenceFactRule> {
    if !card.confidence_rule.is_empty() {
        card.confidence_rule.get(fact_id).copied()
    } else if card.schema_version == MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION {
        Some(infer_legacy_confidence_rule(fact_id))
    } else {
        None
    }
}

pub fn evidence_lines_for_card(card: &PlaybookCard, facts: &FactMap) -> Vec<EvidenceFactLine> {
    declared_evidence_ids(card)
        .iter()
        .map(|fact_id| {
            let key = FactKey::new(fact_id.clone()).ok();
            let value = key.as_ref().and_then(|key| facts.get(key));
            EvidenceFactLine {
                fact_id: fact_id.clone(),
                label: fact_label(fact_id),
                text: value.map_or_else(
                    || "unavailable".to_string(),
                    |value| format_fact_value(fact_id, value, facts),
                ),
                present: value.is_some(),
                rule: confidence_rule_for(card, fact_id),
            }
        })
        .collect()
}

pub fn present_evidence(lines: Vec<EvidenceFactLine>) -> EvidencePresentation {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for line in lines {
        if seen.insert((line.fact_id.clone(), line.text.clone())) {
            unique.push(line);
        }
    }
    let text = unique
        .iter()
        .map(|line| format!("• {}: {}", line.label, line.text))
        .collect::<Vec<_>>()
        .join("\n");
    EvidencePresentation {
        text,
        confidence: confidence_for_lines(unique.iter()),
    }
}

pub fn confidence_for_lines<'a>(
    lines: impl IntoIterator<Item = &'a EvidenceFactLine>,
) -> Option<EvidenceConfidence> {
    let mut groups = BTreeSet::new();
    let mut counted_fact_ids = BTreeSet::new();
    let mut strong_facts = 0_usize;
    let mut weak_facts = 0_usize;
    for line in lines {
        if !line.present {
            continue;
        }
        let Some(rule) = line.rule else {
            continue;
        };
        if !counted_fact_ids.insert(line.fact_id.clone()) {
            continue;
        }
        groups.insert(rule.group);
        match rule.strength {
            PlaybookEvidenceStrength::Strong => strong_facts += 1,
            PlaybookEvidenceStrength::Weak => weak_facts += 1,
        }
    }
    if groups.len() >= 2 {
        Some(EvidenceConfidence::High)
    } else if strong_facts >= 1 || weak_facts >= 2 {
        Some(EvidenceConfidence::Medium)
    } else if weak_facts == 1 {
        Some(EvidenceConfidence::Low)
    } else {
        None
    }
}

pub fn fact_label(fact_id: &str) -> String {
    match fact_id {
        "app" => return "Application".into(),
        "app_path" => return "Application path".into(),
        "ip" => return "IP address".into(),
        "mac" => return "MAC address".into(),
        "hit_count" => return "Hit count".into(),
        "mdns_service_count" => return "mDNS service count".into(),
        "ipv4_address_count" => return "IPv4 address count".into(),
        "tls_scope_count" => return "TLS scope count".into(),
        "active_outbound_initiation_observed" => return "Outbound initiation observed".into(),
        _ => {}
    }
    let mut words = Vec::new();
    for word in fact_id.split('_').filter(|word| !word.is_empty()) {
        let formatted = match word {
            "asn" | "cdn" | "dns" | "ip" | "mac" | "tls" => word.to_uppercase(),
            "mdns" => "mDNS".into(),
            "ipv4" => "IPv4".into(),
            "ipv6" => "IPv6".into(),
            _ => word.to_string(),
        };
        words.push(formatted);
    }
    if words.is_empty() {
        return "Fact".into();
    }
    if let Some(first) = words.first_mut()
        && first
            .chars()
            .next()
            .is_some_and(|character| character.is_lowercase())
        && !first.chars().any(|character| character.is_uppercase())
    {
        let mut chars = first.chars();
        if let Some(first_character) = chars.next() {
            let replacement = first_character.to_uppercase().collect::<String>() + chars.as_str();
            *first = replacement;
        }
    }
    words.join(" ")
}

fn is_port_fact(fact_id: &str) -> bool {
    fact_id == "port"
        || fact_id == "port_range"
        || fact_id.ends_with("_port")
        || fact_id.ends_with("_ports")
}

pub fn format_fact_value(fact_id: &str, value: &FactValue, facts: &FactMap) -> String {
    match value {
        FactValue::Text(text) => {
            if is_port_fact(fact_id) {
                format_port_list(text, protocol_context(facts))
            } else {
                text.clone()
            }
        }
        FactValue::Integer(number) => format_integer_fact(fact_id, *number, facts),
        FactValue::Boolean(flag) => if *flag { "yes" } else { "no" }.to_string(),
        FactValue::TimestampUnixMs(timestamp) => format_timestamp_unix_ms(*timestamp),
        FactValue::DurationMs(duration) => format_duration_ms(*duration),
        FactValue::TextList(items) => {
            if items.is_empty() {
                "none".into()
            } else {
                items.join(", ")
            }
        }
        FactValue::IntegerList(items) => {
            if items.is_empty() {
                "none".into()
            } else {
                let text = items
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                if is_port_fact(fact_id) {
                    format_port_list(&text, protocol_context(facts))
                } else {
                    text.replace(',', ", ")
                }
            }
        }
    }
}

fn format_integer_fact(fact_id: &str, number: i64, facts: &FactMap) -> String {
    if is_port_fact(fact_id) && (0..=65535).contains(&number) {
        return format_port_list(&number.to_string(), protocol_context(facts));
    }
    if (fact_id.ends_with("_bytes") || fact_id == "bytes")
        && let Ok(bytes) = u64::try_from(number)
    {
        return format_bytes(bytes);
    }
    if fact_id == "confidence" || fact_id.ends_with("_percent") {
        return format!("{number}%");
    }
    for (singular, plural) in [
        ("day", "days"),
        ("hour", "hours"),
        ("minute", "minutes"),
        ("second", "seconds"),
    ] {
        if fact_id == singular || fact_id == plural || fact_id.ends_with(&format!("_{plural}")) {
            return format!("{number} {}", if number == 1 { singular } else { plural });
        }
    }
    number.to_string()
}

fn format_timestamp_unix_ms(timestamp: i64) -> String {
    if timestamp <= 0 {
        return "never".into();
    }
    let seconds = timestamp.div_euclid(1000);
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|datetime| datetime.format(UTC_TIME_FORMAT).ok())
        .unwrap_or_else(|| format!("{timestamp} ms since the Unix epoch"))
}

pub fn format_duration_ms(duration: u64) -> String {
    if duration == 0 {
        return "0 seconds".into();
    }
    let mut remaining = duration;
    let mut parts = Vec::new();
    for (unit_ms, singular, plural) in [
        (86_400_000_u64, "day", "days"),
        (3_600_000_u64, "hour", "hours"),
        (60_000_u64, "minute", "minutes"),
        (1_000_u64, "second", "seconds"),
        (1_u64, "millisecond", "milliseconds"),
    ] {
        let count = remaining / unit_ms;
        remaining %= unit_ms;
        if count > 0 {
            parts.push(format!(
                "{count} {}",
                if count == 1 { singular } else { plural }
            ));
        }
    }
    parts.join(" ")
}

fn protocol_context(facts: &FactMap) -> Option<&str> {
    facts.iter().find_map(|(key, value)| {
        if key.as_str() != "protocol" {
            return None;
        }
        match value {
            FactValue::Text(protocol) => Some(protocol.as_str()),
            _ => None,
        }
    })
}

fn service_names() -> &'static BTreeMap<(u16, &'static str), &'static str> {
    static SERVICES: OnceLock<BTreeMap<(u16, &'static str), &'static str>> = OnceLock::new();
    SERVICES.get_or_init(|| {
        let mut services = BTreeMap::new();
        for line in include_str!("../../assets/services.tsv").lines() {
            let mut parts = line.split('\t');
            let (Some(port), Some(protocol), Some(name)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if let Ok(port) = port.parse::<u16>() {
                services.entry((port, protocol)).or_insert(name);
            }
        }
        services
    })
}

fn service_name(port: u16, protocol: &str) -> Option<&'static str> {
    match protocol {
        "tcp" => service_names().get(&(port, "tcp")).copied(),
        "udp" => service_names().get(&(port, "udp")).copied(),
        _ => None,
    }
}

pub fn port_service_name(port: u16, protocol: &str) -> Option<&'static str> {
    service_name(port, &protocol.to_ascii_lowercase())
}

pub fn format_port_list(text: &str, protocol: Option<&str>) -> String {
    text.split(',')
        .map(|part| format_port_token(part.trim(), protocol))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_port_token(token: &str, protocol: Option<&str>) -> String {
    if token.is_empty()
        || token.eq_ignore_ascii_case("any")
        || token.eq_ignore_ascii_case("all ports")
        || token.contains('-')
    {
        return token.to_string();
    }
    let (port_text, embedded_protocol) = token
        .split_once('/')
        .map_or((token, None), |(port, protocol)| {
            (port, Some(protocol.to_ascii_lowercase()))
        });
    let embedded_protocol =
        embedded_protocol.filter(|protocol| matches!(protocol.as_str(), "tcp" | "udp"));
    let Ok(port) = port_text.parse::<u16>() else {
        return token.to_string();
    };
    let explicit_protocol = embedded_protocol.or_else(|| {
        protocol.and_then(|protocol| {
            let protocol = protocol.trim().to_ascii_lowercase();
            matches!(protocol.as_str(), "tcp" | "udp").then_some(protocol)
        })
    });
    if let Some(protocol) = explicit_protocol {
        if let Some(name) = service_name(port, &protocol) {
            return format!("{port}/{} ({name})", protocol.to_uppercase());
        }
        return format!("{port}/{}", protocol.to_uppercase());
    }
    if token.contains('/') {
        return token.to_string();
    }
    let tcp = service_name(port, "tcp");
    let udp = service_name(port, "udp");
    match (tcp, udp) {
        (Some(tcp_name), Some(udp_name)) if tcp_name == udp_name => {
            format!("{port} ({tcp_name})")
        }
        (Some(tcp_name), Some(udp_name)) => format!("{port} (tcp: {tcp_name}, udp: {udp_name})"),
        (Some(name), None) => format!("{port} (tcp: {name})"),
        (None, Some(name)) => format!("{port} (udp: {name})"),
        (None, None) => port_text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::playbooks::PlaybookEvidenceGroup;
    use std::collections::BTreeMap;

    fn playbook_card(
        schema_version: u32,
        vars: &[&str],
        evidence: &[&str],
        confidence_rule: BTreeMap<String, PlaybookConfidenceFactRule>,
    ) -> PlaybookCard {
        PlaybookCard {
            schema_version,
            id: "PB-T99".into(),
            title: "test".into(),
            severity_hint: crate::assistant::Severity::Low,
            vars: vars.iter().map(|value| (*value).into()).collect(),
            fires_when: "test".into(),
            not_when: "test".into(),
            meaning: "test".into(),
            why: "test".into(),
            if_allowed: "test".into(),
            if_blocked: "test".into(),
            if_ignored: "test".into(),
            steps: vec!["test".into()],
            adjust: Vec::new(),
            evidence: evidence.iter().map(|value| (*value).into()).collect(),
            confidence_rule,
            related: Vec::new(),
            false_positive: None,
            suggest: Vec::new(),
        }
    }

    fn fact_key(value: &str) -> FactKey {
        FactKey::new(value).expect("valid test fact key")
    }

    fn evidence_fact(key: &str, value: FactValue) -> (FactKey, FactValue) {
        (fact_key(key), value)
    }

    fn rule(
        group: PlaybookEvidenceGroup,
        strength: PlaybookEvidenceStrength,
    ) -> PlaybookConfidenceFactRule {
        PlaybookConfidenceFactRule { group, strength }
    }

    #[test]
    fn evidence_formatting_uses_units_times_and_service_names() {
        let mut facts = FactMap::from([evidence_fact("protocol", FactValue::Text("tcp".into()))]);
        assert_eq!(
            format_fact_value("days", &FactValue::Integer(1), &facts),
            "1 day"
        );
        assert_eq!(
            format_fact_value("window_minutes", &FactValue::Integer(10), &facts),
            "10 minutes"
        );
        assert_eq!(
            format_fact_value("byte_count", &FactValue::Integer(2048), &facts),
            "2048"
        );
        assert_eq!(
            format_fact_value("rx_bytes", &FactValue::Integer(2048), &facts),
            "2.0 KiB"
        );
        assert_eq!(
            format_fact_value(
                "updated",
                &FactValue::TimestampUnixMs(1_704_067_200_000),
                &facts
            ),
            "2024-01-01 00:00 UTC"
        );
        assert_eq!(
            format_fact_value("age", &FactValue::DurationMs(90_000), &facts),
            "1 minute 30 seconds"
        );
        assert_eq!(
            format_fact_value("port", &FactValue::Integer(443), &facts),
            "443/TCP (https)"
        );
        facts.insert(fact_key("protocol"), FactValue::Text("any".into()));
        assert_eq!(
            format_fact_value("port", &FactValue::Text("443".into()), &facts),
            "443 (https)"
        );
        assert_eq!(
            format_fact_value("port_range", &FactValue::Text("443".into()), &facts),
            "443 (https)"
        );
        assert_eq!(
            format_fact_value("port", &FactValue::Text("443/tcp".into()), &facts),
            "443/TCP (https)"
        );
        assert_eq!(
            format_fact_value("port", &FactValue::Text("9/sctp".into()), &facts),
            "9/sctp"
        );
        assert_eq!(
            format_fact_value("open_ports", &FactValue::IntegerList(vec![443]), &facts),
            "443 (https)"
        );
    }

    #[test]
    fn legacy_group_inference_covers_the_four_required_groups() {
        assert_eq!(
            infer_legacy_confidence_rule("app").group,
            PlaybookEvidenceGroup::Identity
        );
        assert_eq!(
            infer_legacy_confidence_rule("destination").group,
            PlaybookEvidenceGroup::Destination
        );
        assert_eq!(
            infer_legacy_confidence_rule("hit_count").group,
            PlaybookEvidenceGroup::Behaviour
        );
        assert_eq!(
            infer_legacy_confidence_rule("port").group,
            PlaybookEvidenceGroup::Protocol
        );
        assert_eq!(
            infer_legacy_confidence_rule("hit_count").strength,
            PlaybookEvidenceStrength::Strong
        );
    }

    #[test]
    fn confidence_boundaries_match_the_required_rule() {
        let strong_behaviour = rule(
            PlaybookEvidenceGroup::Behaviour,
            PlaybookEvidenceStrength::Strong,
        );
        let weak_identity = rule(
            PlaybookEvidenceGroup::Identity,
            PlaybookEvidenceStrength::Weak,
        );
        let mut card = playbook_card(
            2,
            &[],
            &["name", "hit_count"],
            BTreeMap::from([
                ("name".into(), weak_identity),
                ("hit_count".into(), strong_behaviour),
            ]),
        );
        let mut facts = FactMap::from([
            evidence_fact("name", FactValue::Text("sample".into())),
            evidence_fact("hit_count", FactValue::Integer(3)),
        ]);
        let presentation = present_evidence(evidence_lines_for_card(&card, &facts));
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::High));

        facts.remove(&fact_key("name"));
        let presentation = present_evidence(evidence_lines_for_card(&card, &facts));
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::Medium));
        assert!(presentation.text.contains("Name: unavailable"));

        card.confidence_rule.insert(
            "hit_count".into(),
            rule(
                PlaybookEvidenceGroup::Behaviour,
                PlaybookEvidenceStrength::Weak,
            ),
        );
        facts.insert(fact_key("name"), FactValue::Text("sample".into()));
        let presentation = present_evidence(evidence_lines_for_card(&card, &facts));
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::High));

        facts.remove(&fact_key("name"));
        let presentation = present_evidence(evidence_lines_for_card(&card, &facts));
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::Low));
    }

    #[test]
    fn two_weak_facts_from_one_group_are_medium() {
        let weak_behaviour = rule(
            PlaybookEvidenceGroup::Behaviour,
            PlaybookEvidenceStrength::Weak,
        );
        let card = playbook_card(
            2,
            &[],
            &["score", "confidence"],
            BTreeMap::from([
                ("score".into(), weak_behaviour),
                ("confidence".into(), weak_behaviour),
            ]),
        );
        let facts = FactMap::from([
            evidence_fact("score", FactValue::Integer(70)),
            evidence_fact("confidence", FactValue::Integer(40)),
        ]);
        let presentation = present_evidence(evidence_lines_for_card(&card, &facts));
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::Medium));
    }

    #[test]
    fn legacy_cards_use_vars_but_schema_v2_absence_stays_empty() {
        let legacy = playbook_card(1, &["name"], &[], BTreeMap::new());
        let facts = FactMap::from([evidence_fact("name", FactValue::Text("sample".into()))]);
        let lines = evidence_lines_for_card(&legacy, &facts);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].fact_id, "name");

        let schema_v2 = playbook_card(2, &["name"], &[], BTreeMap::new());
        assert!(evidence_lines_for_card(&schema_v2, &facts).is_empty());
        let presentation = present_evidence(evidence_lines_for_card(&schema_v2, &facts));
        assert_eq!(presentation, EvidencePresentation::default());
    }

    #[test]
    fn duplicate_fact_ids_do_not_count_twice_toward_medium_confidence() {
        let weak_behaviour = rule(
            PlaybookEvidenceGroup::Behaviour,
            PlaybookEvidenceStrength::Weak,
        );
        let line = |text: &str| EvidenceFactLine {
            fact_id: "score".into(),
            label: "Score".into(),
            text: text.into(),
            present: true,
            rule: Some(weak_behaviour),
        };
        let presentation = present_evidence(vec![line("70"), line("71")]);
        assert_eq!(presentation.confidence, Some(EvidenceConfidence::Low));
    }

    #[test]
    fn missing_declared_facts_are_visible_but_do_not_create_confidence() {
        let card = playbook_card(1, &["name"], &[], BTreeMap::new());
        let presentation = present_evidence(evidence_lines_for_card(&card, &FactMap::new()));
        assert_eq!(presentation.text, "• Name: unavailable");
        assert_eq!(presentation.confidence, None);
    }

    #[test]
    fn evidence_output_order_and_deduplication_are_deterministic() {
        let card = playbook_card(1, &["hit_count", "days"], &[], BTreeMap::new());
        let first_facts = FactMap::from([
            evidence_fact("days", FactValue::Integer(31)),
            evidence_fact("hit_count", FactValue::Integer(0)),
        ]);
        let second_facts = FactMap::from([
            evidence_fact("hit_count", FactValue::Integer(0)),
            evidence_fact("days", FactValue::Integer(31)),
        ]);
        let first = present_evidence(evidence_lines_for_card(&card, &first_facts));
        let second = present_evidence(evidence_lines_for_card(&card, &second_facts));
        assert_eq!(first, second);
        assert!(first.text.starts_with("• Hit count: 0\n• Days: 31 days"));
    }
}
