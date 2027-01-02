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

#[test]
fn unrepresentable_timestamps_fall_back_to_epoch_milliseconds_text() {
    assert_eq!(
        format_timestamp_unix_ms(i64::MAX),
        format!("{} ms since the Unix epoch", i64::MAX)
    );
}
