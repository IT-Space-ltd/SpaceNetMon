use super::*;
use crate::assistant::facts::{FactKey, FactValue};
use serde_json::json;

fn sample_value(variable: &str) -> FactValue {
    match variable {
        "days" => FactValue::Integer(45),
        "count" => FactValue::Integer(7),
        "port" => FactValue::Integer(5900),
        "score" => FactValue::Integer(35),
        "minutes" => FactValue::Integer(10),
        "old_score" => FactValue::Integer(80),
        "new_score" => FactValue::Integer(35),
        "attempts" => FactValue::Integer(3),
        "hours" => FactValue::Integer(24),
        "bad_lines" => FactValue::Integer(6),
        "rule_name" => FactValue::Text("sample-rule".into()),
        "other_rule_name" => FactValue::Text("other-rule".into()),
        "shadow_rule_name" => FactValue::Text("shadow-rule".into()),
        "direction" => FactValue::Text("outgoing".into()),
        "protocol" => FactValue::Text("tcp".into()),
        "since" => FactValue::Text("2026-12-17 12:00".into()),
        "port_range" => FactValue::Text("1000-2000".into()),
        "app_path" => FactValue::Text("/opt/sample-app".into()),
        "device_name" => FactValue::Text("sample-device".into()),
        "other_device_name" => FactValue::Text("other-device".into()),
        "service_name" => FactValue::Text("sample-service".into()),
        "app" => FactValue::Text("sample-app".into()),
        "ip" => FactValue::Text("192.0.2.10".into()),
        "list_name" => FactValue::Text("sample-list".into()),
        "domain" => FactValue::Text("example.test".into()),
        "item" => FactValue::Text("sample-item".into()),
        "factor" => FactValue::Text("sample-factor".into()),
        "destination" => FactValue::Text("destination.example.test".into()),
        "reason" => FactValue::Text("sample reason".into()),
        "resolver" => FactValue::Text("192.0.2.53".into()),
        "pattern" => FactValue::Text("*.example.test".into()),
        "vendor" => FactValue::Text("Sample Vendor".into()),
        "mac" => FactValue::Text("02:00:00:00:00:01".into()),
        "category" => FactValue::Text("banking".into()),
        "backend" => FactValue::Text("nftables".into()),
        "warnings" => FactValue::Text("sample warning".into()),
        "error" => FactValue::Text("sample error".into()),
        "firewall_rule_count" | "blocked_count_24h" => FactValue::Integer(200),
        "retained_forwarded_source_count" => FactValue::Integer(128),
        "hits"
        | "hit_count"
        | "encrypted_dns_failure_count"
        | "upstream_error_count"
        | "omitted_list_row_count" => FactValue::Integer(3),
        "inbound_open_port_count" => FactValue::Integer(100),
        "group" => FactValue::Text("sample-group".into()),
        "group_rule_count" | "mdns_service_count" => FactValue::Integer(5),
        "device_kind" => FactValue::Text("unknown".into()),
        "confidence" => FactValue::Integer(30),
        "address" => FactValue::Text("192.0.2.20".into()),
        "addresses" => FactValue::TextList(vec!["192.0.2.20".into(), "192.0.2.21".into()]),
        "hostname" => FactValue::Text("sample-hostname".into()),
        "network_device_count" => FactValue::Integer(512),
        "retained_query_row_count" => FactValue::Integer(500),
        "ipv4_address_count" | "unavailable_check_count" | "gateway_count" => FactValue::Integer(2),
        "omitted_scorecard_row_count"
        | "omitted_personal_entry_count"
        | "omitted_threat_hit_row_count"
        | "omitted_tls_flow_row_count" => FactValue::Integer(12),
        "retained_blocked_row_count" => FactValue::Integer(100),
        "threat_kind" => FactValue::Text("ip".into()),
        "value" => FactValue::Text("192.0.2.10".into()),
        "blocked_count_hour" => FactValue::Integer(20),
        "blocked_percent" => FactValue::Integer(40),
        "retained_query_count" | "distinct_blocked_domain_count" => FactValue::Integer(50),
        "mode" => FactValue::Text("BlockedOnly".into()),
        "until" => FactValue::Text("2026-12-17 12:30".into()),
        "processes" => FactValue::TextList(vec!["sample-app".into(), "other-app".into()]),
        "inspect_domain" => FactValue::Text("inspect.example.test".into()),
        "tls_scope_count" => FactValue::Integer(256),
        "window_minutes" => FactValue::Integer(60),
        "hour" => FactValue::Text("03:00 UTC".into()),
        "purpose" => FactValue::Text("update".into()),
        _ => FactValue::Text(format!("sample-{variable}")),
    }
}

fn sample_facts(card: &PlaybookCard) -> FactMap {
    card.vars
        .iter()
        .filter_map(|variable| {
            FactKey::new(variable)
                .ok()
                .map(|key| (key, sample_value(variable)))
        })
        .collect()
}

fn valid_card(id: &str) -> serde_json::Value {
    json!({
        "id": id,
        "title": "Test card",
        "severity_hint": "Low",
        "vars": ["name"],
        "fires_when": "The test fact is present.",
        "not_when": "The user approved it.",
        "meaning": "The item {name} is present.",
        "why": "This is a controlled test card.",
        "if_allowed": "The item stays as it is.",
        "if_blocked": "Changing it removes the test state.",
        "if_ignored": "The item stays present.",
        "steps": ["Review the item."],
        "adjust": [{
            "target": "firewall_rule_editor",
            "prefill_keys": ["rule_id"],
            "actions": ["disable"],
            "instruction": "Open the rule editor and review the item."
        }]
    })
}

fn lint_messages(document: serde_json::Value) -> Vec<String> {
    load_playbook_cards_json(&serde_json::to_string(&document).expect("document serializes"))
        .expect_err("document should fail lint")
        .issues
        .iter()
        .map(|issue| issue.message.clone())
        .collect()
}

fn single_linted_card(card: serde_json::Value) -> PlaybookCard {
    let document = json!({ "schema_version": 1, "cards": [card] });
    load_playbook_cards_json(&serde_json::to_string(&document).expect("document serializes"))
        .expect("test card lints clean")
        .iter()
        .next()
        .cloned()
        .expect("test card is present")
}

#[test]
fn committed_macos_note_lists_match_owner_review_decision() {
    assert_eq!(
        MACOS_FLAGGED_CARDS_LIST,
        concat!(
            "PB-T01\n", "PB-T06\n", "PB-T07\n", "PB-T09\n", "PB-C03\n", "PB-C04\n", "PB-C05\n",
            "PB-B03\n", "PB-B04\n", "PB-U01\n", "PB-Y01\n", "PB-Y02\n", "PB-Y03\n", "PB-Y04\n",
            "PB-Y06\n", "PB-K03\n", "PB-K04\n",
        )
    );
    assert_eq!(
        MACOS_REVIEWED_NOT_FLAGGED_LIST,
        concat!(
            "PB-R06\n", "PB-R15\n", "PB-T02\n", "PB-T04\n", "PB-T08\n", "PB-T10\n", "PB-T11\n",
            "PB-D01\n", "PB-D03\n", "PB-R17\n", "PB-R24\n", "PB-R34\n", "PB-T29\n", "PB-T32\n",
            "PB-D23\n", "PB-D24\n", "PB-D25\n", "PB-D27\n", "PB-D28\n", "PB-D29\n", "PB-D30\n",
            "PB-L12\n", "PB-C01\n", "PB-C06\n", "PB-U02\n", "PB-Y05\n", "PB-K01\n", "PB-K02\n",
        )
    );
    assert_eq!(macos_committed_note_list_counts(), (17, 28));
    assert!(macos_no_program_rules_note_flagged("PB-Y03"));
    assert!(!macos_no_program_rules_note_flagged("PB-Y05"));
    let set = embedded_playbooks().expect("embedded playbooks lint clean");
    assert!(macos_note_list_validation_errors(set).is_empty());
}

#[test]
fn macos_note_list_validation_reports_all_owner_invariants() {
    let mut card = valid_card("PB-T99");
    card["vars"] = json!(["name", "app"]);
    card["if_blocked"] = json!("If you block it, {app} loses network access.");
    let card = single_linted_card(card);
    let set = PlaybookSet::new(vec![card]);
    let errors = macos_note_list_validation_errors_for(&set, "PB-T98\nPB-T08\n", "PB-T98\n");
    for expected in [
        "macOS note review list id PB-T98 does not exist",
        "card id PB-T98 is in both macOS note review lists",
        "retired card PB-T08 must not be in the macOS flagged list",
        "card PB-T99 matches the macOS review text rule but is in neither committed list",
    ] {
        assert!(
            errors.iter().any(|error| error == expected),
            "missing macOS list lint error {expected:?}: {errors:?}"
        );
    }
}

#[test]
fn embedded_playbooks_load_exactly_once() {
    let set = embedded_playbooks().expect("embedded playbooks lint clean");
    assert_eq!(set.len(), EMBEDDED_PLAYBOOK_COUNT);
    assert_eq!(set.len(), 179);
    assert!(!set.is_empty());
    let ids: Vec<&str> = set.iter().map(|card| card.id.as_str()).collect();
    assert_eq!(ids.as_slice(), EMBEDDED_PLAYBOOK_IDS);
    for id in &EMBEDDED_PLAYBOOK_IDS[..ORIGINAL_PLAYBOOK_COUNT] {
        let card = set.get(id).expect("embedded original card");
        assert_eq!(card.schema_version, 1);
        assert!(card.evidence.is_empty());
        assert!(card.confidence_rule.is_empty());
        assert!(card.related.is_empty());
        assert!(card.false_positive.is_none());
        assert!(card.suggest.is_empty());
    }
    for id in ["PB-C01", "PB-C03", "PB-C04", "PB-C05", "PB-C06"] {
        let card = set.get(id).expect("embedded catalog card");
        assert_eq!(card.schema_version, 2);
        assert_eq!(card.group(), Some(PlaybookGroup::Catalog));
        assert!(card.false_positive.is_some());
    }
    for (id, group) in [
        ("PB-B03", PlaybookGroup::Baseline),
        ("PB-B04", PlaybookGroup::Baseline),
        ("PB-U01", PlaybookGroup::Purpose),
        ("PB-U02", PlaybookGroup::Purpose),
        ("PB-U03", PlaybookGroup::Purpose),
    ] {
        let card = set.get(id).expect("embedded baseline/purpose card");
        assert_eq!(card.schema_version, 2);
        assert_eq!(card.group(), Some(group));
        assert!(card.false_positive.is_some());
    }
    for id in [
        "PB-Y01", "PB-Y02", "PB-Y03", "PB-Y04", "PB-Y05", "PB-Y06", "PB-K01", "PB-K02", "PB-K03",
        "PB-K04", "PB-N26", "PB-N27", "PB-N28", "PB-H01", "PB-H02", "PB-H03", "PB-H04", "PB-H05",
        "PB-H06",
    ] {
        let card = set.get(id).expect("embedded batch3 card");
        assert_eq!(card.schema_version, 2);
        assert!(card.false_positive.is_some());
        assert_eq!(
            card.consequence_labels().expect("batch3 labels"),
            ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
                if_ignored: "If you ignore this",
            }
        );
    }
    assert!(set.iter().all(|card| card.consequence_labels().is_some()));
}

#[test]
fn catalog_cards_preserve_owner_approved_prose_bytes() {
    let approved: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.devin/task-inputs/assistant/dt14-review/batch-01-catalog-approved.json"
    )))
    .expect("owner approval input parses");
    let approved_cards = approved["cards"].as_array().expect("approval cards array");
    let catalog = load_playbook_cards_json(EMBEDDED_CATALOG_CARDS_JSON)
        .expect("embedded catalog cards lint clean");
    assert_eq!(catalog.len(), approved_cards.len());
    for (card, approved_card) in catalog.iter().zip(approved_cards) {
        assert_eq!(card.id, approved_card["id"].as_str().expect("approved id"));
        assert_eq!(
            card.vars,
            approved_card["placeholder_inventory"]
                .as_array()
                .expect("approved placeholder inventory")
                .iter()
                .map(|value| value.as_str().expect("approved placeholder").to_string())
                .collect::<Vec<_>>()
        );
        for (actual, field) in [
            (&card.title, "title"),
            (&card.fires_when, "fires_when"),
            (&card.not_when, "not_when"),
            (&card.meaning, "meaning"),
            (&card.why, "why"),
            (&card.if_allowed, "if_allowed"),
            (&card.if_blocked, "if_blocked"),
            (&card.if_ignored, "if_ignored"),
        ] {
            assert_eq!(
                actual,
                approved_card[field].as_str().expect("approved prose"),
                "{} {} must preserve owner-approved bytes",
                card.id,
                field
            );
        }
        assert_eq!(
            card.steps,
            approved_card["steps"]
                .as_array()
                .expect("approved steps")
                .iter()
                .map(|value| value.as_str().expect("approved step").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            card.false_positive.as_deref(),
            approved_card["false_positive"].as_str()
        );
        assert_eq!(
            card.consequence_labels().expect("catalog labels"),
            ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
                if_ignored: "If you ignore this",
            }
        );
    }
}

#[test]
fn baseline_purpose_cards_preserve_owner_approved_prose_bytes() {
    let approved: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json"
    )))
    .expect("owner approval input parses");
    let approved_cards = approved["cards"].as_array().expect("approval cards array");
    let baseline_purpose = load_playbook_cards_json(EMBEDDED_BASELINE_PURPOSE_CARDS_JSON)
        .expect("embedded baseline/purpose cards lint clean");
    assert_eq!(baseline_purpose.len(), approved_cards.len());
    for (card, approved_card) in baseline_purpose.iter().zip(approved_cards) {
        assert_eq!(card.id, approved_card["id"].as_str().expect("approved id"));
        assert_eq!(
            card.vars,
            approved_card["placeholder_inventory"]
                .as_array()
                .expect("approved placeholder inventory")
                .iter()
                .map(|value| value.as_str().expect("approved placeholder").to_string())
                .collect::<Vec<_>>()
        );
        for (actual, field) in [
            (&card.title, "title"),
            (&card.fires_when, "fires_when"),
            (&card.not_when, "not_when"),
            (&card.meaning, "meaning"),
            (&card.why, "why"),
            (&card.if_allowed, "if_allowed"),
            (&card.if_blocked, "if_blocked"),
            (&card.if_ignored, "if_ignored"),
        ] {
            assert_eq!(
                actual,
                approved_card[field].as_str().expect("approved prose"),
                "{} {} must preserve owner-approved bytes",
                card.id,
                field
            );
        }
        assert_eq!(
            card.steps,
            approved_card["steps"]
                .as_array()
                .expect("approved steps")
                .iter()
                .map(|value| value.as_str().expect("approved step").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            card.false_positive.as_deref(),
            approved_card["false_positive"].as_str()
        );
        assert_eq!(
            card.consequence_labels().expect("baseline/purpose labels"),
            ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
                if_ignored: "If you ignore this",
            }
        );
    }
}

#[test]
fn retired_duplicate_cards_remain_embedded_but_are_not_evaluatable() {
    assert_eq!(
        RETIRED_DUPLICATE_PLAYBOOKS,
        &[("PB-T08", "PB-T16"), ("PB-T11", "PB-T23")]
    );
    let set = embedded_playbooks().expect("embedded playbooks");
    for &(retired, replacement) in RETIRED_DUPLICATE_PLAYBOOKS {
        assert!(
            set.get(retired).is_some(),
            "{retired} remains byte-locked embedded data"
        );
        assert!(
            set.get(replacement).is_some(),
            "{replacement} remains embedded"
        );
        assert_eq!(retired_duplicate_replacement(retired), Some(replacement));
        assert!(
            playbook_reference_for_finding(
                &FindingKind::new(retired).expect("valid retired finding kind")
            )
            .is_none(),
            "{retired} must not be evaluatable after retirement"
        );
        assert!(
            playbook_reference_for_finding(
                &FindingKind::new(replacement).expect("valid replacement finding kind")
            )
            .is_some(),
            "{replacement} remains evaluatable"
        );
    }
    assert_eq!(retired_duplicate_replacement("PB-T16"), None);
}

#[test]
fn consequence_labels_follow_the_ai100_group_table() {
    assert_eq!(
        PlaybookGroup::RulesPolicy.consequence_labels().if_allowed,
        "If you keep it as it is"
    );
    assert_eq!(
        PlaybookGroup::Threats.consequence_labels().if_blocked,
        "If you block it"
    );
    assert_eq!(
        PlaybookGroup::DnsAdblock.consequence_labels().if_allowed,
        "If you leave it as it is"
    );
    assert_eq!(
        PlaybookGroup::Network.consequence_labels().if_allowed,
        "If you trust it"
    );
    assert_eq!(
        PlaybookGroup::TlsInspection.consequence_labels().if_allowed,
        "If you keep it on"
    );
    assert_eq!(
        PlaybookGroup::TlsInspection.consequence_labels().if_ignored,
        "If you ignore this"
    );
    assert_eq!(
        PlaybookGroup::Catalog.consequence_labels(),
        ConsequenceLabels {
            if_allowed: "If you allow it",
            if_blocked: "If you block it",
            if_ignored: "If you ignore this",
        }
    );
    assert_eq!(
        PlaybookGroup::Baseline.consequence_labels(),
        PlaybookGroup::Catalog.consequence_labels()
    );
    assert_eq!(
        PlaybookGroup::Purpose.consequence_labels(),
        PlaybookGroup::Catalog.consequence_labels()
    );
}

#[test]
fn lint_rejects_undeclared_and_unused_variables() {
    let mut undeclared = valid_card("PB-T99");
    undeclared["meaning"] = json!("The item {other_name} is present.");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [undeclared]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("undeclared variable other_name"))
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unused variable name"))
    );

    let mut unused = valid_card("PB-T99");
    unused["vars"] = json!(["name", "extra"]);
    let messages = lint_messages(json!({"schema_version": 1, "cards": [unused]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unused variable extra"))
    );

    let error = load_playbook_cards_json("not json").expect_err("invalid JSON fails");
    let rendered = error.to_string();
    assert!(rendered.contains("playbook validation failed with 1 issue(s)"));
    assert!(rendered.contains("document: invalid playbook JSON:"));
}

#[test]
fn lint_rejects_missing_fields_word_overflow_unknown_adjust_and_duplicate_ids() {
    let mut missing = valid_card("PB-T99");
    missing.as_object_mut().expect("object").remove("why");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [missing]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "missing field: why")
    );

    let mut long = valid_card("PB-T99");
    long["why"] = json!(vec!["word"; MAX_CARD_TEXT_WORDS + 1].join(" "));
    let messages = lint_messages(json!({"schema_version": 1, "cards": [long]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("why is over the 80-word limit"))
    );

    let mut missing_nested = valid_card("PB-T99");
    missing_nested["adjust"][0]
        .as_object_mut()
        .expect("adjust object")
        .remove("prefill_keys");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_nested]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("missing field: prefill_keys"))
    );

    let mut missing_instruction = valid_card("PB-T99");
    missing_instruction["adjust"][0]
        .as_object_mut()
        .expect("adjust object")
        .remove("instruction");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_instruction]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("missing adjust instruction"))
    );

    let mut unknown = valid_card("PB-T99");
    unknown["adjust"][0]["target"] = json!("not_a_real_editor");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [unknown]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unknown adjust target not_a_real_editor"))
    );

    let messages = lint_messages(json!({
        "schema_version": 1,
        "cards": [valid_card("PB-T99"), valid_card("PB-T99")]
    }));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("duplicate id"))
    );
}

#[test]
fn lint_accepts_assistant_settings_target_and_rejects_unknown_actions() {
    for action in [
        "edit_sensitivity",
        "edit_assistant_group",
        "mute_application",
    ] {
        let mut card = valid_card("PB-T99");
        card["adjust"][0]["target"] = json!("assistant_settings");
        card["adjust"][0]["actions"] = json!([action]);
        assert!(
            load_playbook_cards_json(
                &serde_json::to_string(&json!({
                    "schema_version": 1,
                    "cards": [card]
                }))
                .expect("document serializes")
            )
            .is_ok(),
            "assistant_settings action {action} must lint clean"
        );
    }

    let mut unknown_action = valid_card("PB-T99");
    unknown_action["adjust"][0]["target"] = json!("assistant_settings");
    unknown_action["adjust"][0]["actions"] = json!(["inspect_connections"]);
    let messages = lint_messages(json!({
        "schema_version": 1,
        "cards": [unknown_action]
    }));
    assert!(
        messages.iter().any(|message| message
            .contains("unknown action inspect_connections for adjust target assistant_settings")),
        "unexpected lint messages: {messages:?}"
    );
}

#[test]
fn lint_requires_not_when_and_rejects_negation_contradictions() {
    let mut missing_not_when = valid_card("PB-T99");
    missing_not_when["not_when"] = json!("");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_not_when]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "missing required not_when")
    );

    let mut contradiction = valid_card("PB-T99");
    contradiction["meaning"] = json!("The item {name} is not encrypted.");
    contradiction["if_allowed"] = json!("The item is encrypted while this stays unchanged.");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [contradiction]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "meaning negation contradicts if_allowed")
    );

    let mut cannot_contradiction = valid_card("PB-T99");
    cannot_contradiction["meaning"] = json!("The item {name} cannot connect.");
    cannot_contradiction["if_allowed"] = json!("The item can connect while this stays unchanged.");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [cannot_contradiction]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "meaning negation contradicts if_allowed")
    );

    let mut consistent = valid_card("PB-T99");
    consistent["meaning"] = json!("The item {name} is not encrypted.");
    consistent["if_allowed"] = json!("The item stays unencrypted.");
    assert!(
        load_playbook_cards_json(
            &serde_json::to_string(&json!({
                "schema_version": 1,
                "cards": [consistent]
            }))
            .expect("document serializes")
        )
        .is_ok(),
        "a corrective rather than contradictory consequence must pass"
    );
}

#[test]
fn schema_v1_fixture_loads_without_v2_fields() {
    let set = load_playbook_cards_json(include_str!(
        "../../../../crates/snm-app/src/assistant/playbooks/testdata/schema-v1-valid.json"
    ))
    .expect("schema v1 fixture loads");
    let card = set.get("PB-T99").expect("fixture card");
    assert_eq!(card.schema_version, 1);
    assert!(card.evidence.is_empty());
    assert!(card.confidence_rule.is_empty());
    assert!(card.related.is_empty());
    assert!(card.false_positive.is_none());
    assert!(card.suggest.is_empty());
}

#[test]
fn schema_v2_fixture_loads_optional_fields_and_renders_them() {
    let set = load_playbook_cards_json(include_str!(
        "../../../../crates/snm-app/src/assistant/playbooks/testdata/schema-v2-valid.json"
    ))
    .expect("schema v2 fixture loads");
    let card = set.get("PB-T98").expect("schema v2 card");
    assert_eq!(card.schema_version, 2);
    assert_eq!(
        card.evidence,
        vec!["name".to_owned(), "hit_count".to_owned()]
    );
    assert_eq!(
        card.confidence_rule.get("name"),
        Some(&PlaybookConfidenceFactRule {
            group: PlaybookEvidenceGroup::Identity,
            strength: PlaybookEvidenceStrength::Weak,
        })
    );
    assert_eq!(
        card.confidence_rule.get("hit_count"),
        Some(&PlaybookConfidenceFactRule {
            group: PlaybookEvidenceGroup::Behaviour,
            strength: PlaybookEvidenceStrength::Strong,
        })
    );
    assert_eq!(card.related, vec!["PB-T99".to_owned()]);
    assert_eq!(
        card.false_positive.as_deref(),
        Some("The item {name} may be a planned test.")
    );
    assert_eq!(
        card.suggest,
        vec!["disable".to_owned(), "keep_watching".to_owned()]
    );

    let rendered = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Linux)
        .expect("render schema v2 card");
    assert_eq!(
        rendered.false_positive.as_deref(),
        Some("The item sample-name may be a planned test.")
    );
    let stable = stable_rendered_output(&rendered);
    assert!(stable.contains("evidence: name,hit_count\n"));
    assert!(stable.contains("confidence_rule hit_count: behaviour strong\n"));
    assert!(stable.contains("confidence_rule name: identity weak\n"));
    assert!(stable.contains("related: PB-T99\n"));
    assert!(stable.contains("false_positive: The item sample-name may be a planned test.\n"));
    assert!(stable.contains("suggest: disable,keep_watching\n"));
}

#[test]
fn schema_v1_rejects_all_v2_only_fields() {
    let mut card = valid_card("PB-T99");
    card["evidence"] = json!(["name"]);
    card["confidence_rule"] = json!({
        "name": {"group": "identity", "strength": "weak"}
    });
    card["related"] = json!(["PB-T99"]);
    card["false_positive"] = json!("This is one sentence.");
    card["suggest"] = json!(["disable"]);
    let messages = lint_messages(json!({"schema_version": 1, "cards": [card]}));
    for field in [
        "evidence",
        "confidence_rule",
        "related",
        "false_positive",
        "suggest",
    ] {
        assert!(
            messages
                .iter()
                .any(|message| message == &format!("{field} requires schema_version 2")),
            "missing schema-version error for {field}: {messages:?}"
        );
    }
}

#[test]
fn schema_v2_malformed_fixture_fails_lint() {
    let error = load_playbook_cards_json(include_str!(
        "../../../../crates/snm-app/src/assistant/playbooks/testdata/schema-v2-malformed.json"
    ))
    .expect_err("malformed schema v2 fixture must fail lint");
    let messages = error
        .issues
        .iter()
        .map(|issue| issue.message.clone())
        .collect::<Vec<_>>();
    for expected in [
        "evidence has more than 5 fact ids",
        "duplicate evidence fact id fact_two",
        "confidence_rule has more than 5 fact rules",
        "invalid confidence_rule group \"network\" for fact fact_two",
        "invalid confidence_rule strength \"certain\" for fact fact_two",
        "confidence_rule fact id fact_six is not listed in evidence",
        "related has more than 3 card ids",
        "related card id must not reference the card itself",
        "duplicate related card id PB-T98",
        "related card id PB-T98 does not exist",
        "false_positive must be one sentence",
        "suggest has more than 3 option ids",
        "duplicate suggested option id disable",
        "suggested option id missing_option is not an adjust action",
    ] {
        assert!(
            messages.iter().any(|message| message.contains(expected)),
            "missing lint error {expected:?}: {messages:?}"
        );
    }
}

#[test]
fn schema_v2_rejects_empty_or_invalid_optional_values() {
    let mut empty = valid_card("PB-T99");
    empty["evidence"] = json!([]);
    empty["confidence_rule"] = json!({});
    empty["related"] = json!([]);
    empty["false_positive"] = json!("");
    empty["suggest"] = json!([]);
    let messages = lint_messages(json!({"schema_version": 2, "cards": [empty]}));
    for field in [
        "evidence",
        "confidence_rule",
        "related",
        "false_positive",
        "suggest",
    ] {
        assert!(
            messages
                .iter()
                .any(|message| message == &format!("{field} must not be empty when present")),
            "missing empty-value error for {field}: {messages:?}"
        );
    }

    let mut invalid = valid_card("PB-T99");
    invalid["evidence"] = json!(["Bad Fact"]);
    invalid["confidence_rule"] = json!({
        "Bad Fact": {"group": "identity", "strength": "weak"}
    });
    invalid["related"] = json!(["pb-t99"]);
    invalid["suggest"] = json!(["Bad Option"]);
    let messages = lint_messages(json!({"schema_version": 2, "cards": [invalid]}));
    for expected in [
        "invalid evidence fact id",
        "invalid confidence fact id",
        "invalid related card id",
        "invalid suggested option id",
    ] {
        assert!(
            messages.iter().any(|message| message.contains(expected)),
            "missing lint error {expected:?}: {messages:?}"
        );
    }

    for field in [
        "evidence",
        "confidence_rule",
        "related",
        "false_positive",
        "suggest",
    ] {
        let mut null_card = valid_card("PB-T99");
        null_card[field] = json!(null);
        let error = load_playbook_cards_json(
            &serde_json::to_string(&json!({"schema_version": 2, "cards": [null_card]}))
                .expect("document serializes"),
        )
        .expect_err("explicit null optional field must fail schema parsing");
        assert!(
            error
                .issues
                .iter()
                .any(|issue| issue.message.contains("invalid type")),
            "missing null-type parse error for {field}: {error}"
        );
    }

    let mut padded = valid_card("PB-T99");
    padded["evidence"] = json!(["name"]);
    padded["confidence_rule"] = json!({
        "name": {"group": " identity ", "strength": "strong"}
    });
    let messages = lint_messages(json!({"schema_version": 2, "cards": [padded]}));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("invalid confidence_rule group \" identity \"")),
        "padded enum values must not be accepted: {messages:?}"
    );
}

#[test]
fn unknown_card_fields_still_fail_lint() {
    let mut unknown = valid_card("PB-T99");
    unknown["unexpected"] = json!(true);
    let error = load_playbook_cards_json(
        &serde_json::to_string(&json!({"schema_version": 2, "cards": [unknown]}))
            .expect("document serializes"),
    )
    .expect_err("unknown field must fail lint");
    assert!(
        error
            .issues
            .iter()
            .any(|issue| issue.message.contains("unknown field")),
        "missing unknown-field parse error: {}",
        error
    );
}

#[test]
fn forbidden_word_lint_grandfathers_exact_legacy_text_only() {
    let mut legacy = valid_card("PB-T14");
    legacy["title"] = json!("Port linked to malware");
    assert!(
        load_playbook_cards_json(
            &serde_json::to_string(&json!({"schema_version": 1, "cards": [legacy]}))
                .expect("document serializes")
        )
        .is_ok(),
        "the exact approved legacy field text remains grandfathered"
    );

    let mut changed = valid_card("PB-T14");
    changed["title"] = json!("Port linked to malware.");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [changed]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "title uses forbidden word malware in new or changed text"),
        "changed legacy text must be linted: {messages:?}"
    );

    let mut reused_on_new_card = valid_card("PB-T99");
    reused_on_new_card["title"] = json!("Port linked to malware");
    let messages = lint_messages(json!({"schema_version": 1, "cards": [reused_on_new_card]}));
    assert!(
        messages
            .iter()
            .any(|message| message == "title uses forbidden word malware in new or changed text"),
        "legacy approval is scoped to the original card and field: {messages:?}"
    );
}

#[test]
fn forbidden_word_lint_covers_every_word_in_new_v2_text() {
    for word in FORBIDDEN_CARD_WORDS {
        let mut card = valid_card("PB-T99");
        card["false_positive"] = json!(format!("This wording uses {word}."));
        let messages = lint_messages(json!({"schema_version": 2, "cards": [card]}));
        assert!(
            messages.iter().any(|message| message
                == &format!("false_positive uses forbidden word {word} in new or changed text")),
            "missing forbidden-word error for {word}: {messages:?}"
        );
    }
}

#[test]
fn rendering_fills_typed_values_and_reports_missing_variables() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let card = set.get("PB-R01").expect("PB-R01");
    let rendered = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Linux)
        .expect("render PB-R01");
    assert_eq!(
        rendered.meaning,
        "The rule sample-rule has not matched any traffic for 45 days."
    );
    let incomplete = FactMap::new();
    assert_eq!(
        render_playbook_card(card, &incomplete, PlaybookPlatform::Linux),
        Err(PlaybookRenderError::MissingVariables(vec![
            "days".into(),
            "rule_name".into()
        ]))
    );
}

#[test]
fn macos_rendering_adds_the_exact_note_only_to_flagged_cards() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let flagged = set.get("PB-T01").expect("PB-T01");
    let macos = render_playbook_card(flagged, &sample_facts(flagged), PlaybookPlatform::Macos)
        .expect("render PB-T01 for macOS");
    assert_eq!(
        macos.if_blocked,
        concat!(
            "The app cannot reach 192.0.2.10. If the app needs it for a normal function, that function may stop.\n",
            "On this computer, rules cannot target a single program, so blocking applies to the destination instead."
        )
    );
    assert_eq!(
        crate::assistant::glossary::test_support::strip_glossary_markup(&macos.styled.if_blocked),
        macos.if_blocked
    );
    for platform in [PlaybookPlatform::Linux, PlaybookPlatform::Windows] {
        let rendered = render_playbook_card(flagged, &sample_facts(flagged), platform)
            .expect("render PB-T01 for a non-macOS platform");
        assert!(
            !rendered
                .if_blocked
                .contains("rules cannot target a single program")
        );
    }

    let reviewed_not_flagged = set.get("PB-T02").expect("PB-T02");
    let rendered = render_playbook_card(
        reviewed_not_flagged,
        &sample_facts(reviewed_not_flagged),
        PlaybookPlatform::Macos,
    )
    .expect("render reviewed-not-flagged PB-T02 for macOS");
    assert!(
        !rendered
            .if_blocked
            .contains("rules cannot target a single program")
    );
}

#[test]
fn macos_program_rule_adjustments_render_as_destination_or_empty_prefill() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let card = set.get("PB-T01").expect("PB-T01");
    let linux = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Linux)
        .expect("render PB-T01 for Linux");
    assert_eq!(linux.adjust[0].prefill_keys, vec!["app", "ip"]);
    assert_eq!(linux.adjust[0].actions, vec!["create_block_rule"]);
    let macos = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Macos)
        .expect("render PB-T01 for macOS");
    assert_eq!(macos.adjust[0].prefill_keys, vec!["ip"]);
    assert_eq!(macos.adjust[0].actions, vec!["create_block_rule"]);

    let edit_card = set.get("PB-T09").expect("PB-T09");
    let macos_edit =
        render_playbook_card(edit_card, &sample_facts(edit_card), PlaybookPlatform::Macos)
            .expect("render PB-T09 for macOS");
    assert_eq!(
        macos_edit.adjust[0].prefill_keys,
        vec!["destination", "port"]
    );
    assert_eq!(macos_edit.adjust[0].actions, vec!["edit_rule"]);

    let mut no_destination = valid_card("PB-T99");
    no_destination["vars"] = json!(["name", "app", "port"]);
    no_destination["adjust"] = json!([
        {
            "target": "firewall_rule_editor",
            "prefill_keys": ["app", "port"],
            "actions": ["create_inbound_block_rule"],
            "instruction": "Open the rule editor and review the item."
        },
        {
            "target": "firewall_rule_editor",
            "prefill_keys": ["app", "port"],
            "actions": ["edit_rule"],
            "instruction": "Open the rule editor and correct the item."
        }
    ]);
    let no_destination = single_linted_card(no_destination);
    let facts = sample_facts(&no_destination);
    let linux = render_playbook_card(&no_destination, &facts, PlaybookPlatform::Linux)
        .expect("render no-destination fixture for Linux");
    assert_eq!(linux.adjust[0].prefill_keys, vec!["app", "port"]);
    let macos = render_playbook_card(&no_destination, &facts, PlaybookPlatform::Macos)
        .expect("render no-destination fixture for macOS");
    assert!(macos.adjust[0].prefill_keys.is_empty());
    assert!(macos.adjust[0].actions.is_empty());
    assert_eq!(macos.adjust[1].prefill_keys, vec!["port"]);
    assert_eq!(macos.adjust[1].actions, vec!["edit_rule"]);

    let mut undeclared_destination = valid_card("PB-T98");
    undeclared_destination["vars"] = json!(["name", "app", "port"]);
    undeclared_destination["adjust"] = json!([{
        "target": "firewall_rule_editor",
        "prefill_keys": ["app", "port"],
        "actions": ["create_block_rule"],
        "instruction": "Open the rule editor and review the item."
    }]);
    let undeclared_destination = single_linted_card(undeclared_destination);
    let mut facts = sample_facts(&undeclared_destination);
    facts.insert(
        FactKey::new("destination").expect("destination fact key"),
        sample_value("destination"),
    );
    let macos = render_playbook_card(&undeclared_destination, &facts, PlaybookPlatform::Macos)
        .expect("render destination fallback fixture for macOS");
    assert_eq!(macos.adjust[0].prefill_keys, vec!["destination", "port"]);
    assert_eq!(macos.adjust[0].actions, vec!["create_block_rule"]);
}

fn stable_output_for_set(set: &PlaybookSet, platform: PlaybookPlatform) -> String {
    let mut actual = String::new();
    for card in set.iter() {
        let rendered = render_playbook_card(card, &sample_facts(card), platform)
            .unwrap_or_else(|error| panic!("{} did not render: {error}", card.id));
        let _ = writeln!(actual, "=== {} ===", card.id);
        actual.push_str(&stable_rendered_output(&rendered));
    }
    actual
}

#[test]
fn original_embedded_cards_keep_byte_locked_stable_golden_output() {
    let set = load_playbook_cards_json(EMBEDDED_CARDS_JSON).expect("original embedded playbooks");
    assert_eq!(set.len(), ORIGINAL_PLAYBOOK_COUNT);
    assert_eq!(
        stable_output_for_set(&set, PlaybookPlatform::Linux),
        include_str!("../../../../crates/snm-app/src/assistant/playbooks/golden-renders.txt")
    );
}

#[test]
fn catalog_cards_render_stable_output_in_separate_golden_file() {
    let set =
        load_playbook_cards_json(EMBEDDED_CATALOG_CARDS_JSON).expect("catalog embedded playbooks");
    assert_eq!(set.len(), CATALOG_PLAYBOOK_COUNT);
    assert_eq!(
        stable_output_for_set(&set, PlaybookPlatform::Linux),
        include_str!(
            "../../../../crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt"
        )
    );
}

#[test]
fn baseline_purpose_cards_render_stable_output_in_separate_golden_file() {
    let set = load_playbook_cards_json(EMBEDDED_BASELINE_PURPOSE_CARDS_JSON)
        .expect("baseline/purpose embedded playbooks");
    assert_eq!(set.len(), BASELINE_PURPOSE_PLAYBOOK_COUNT);
    assert_eq!(
        stable_output_for_set(&set, PlaybookPlatform::Linux),
        include_str!(
            "../../../../crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt"
        )
    );
}

#[test]
fn batch3_cards_render_stable_output_in_separate_golden_file() {
    let set =
        load_playbook_cards_json(EMBEDDED_BATCH3_CARDS_JSON).expect("batch3 embedded playbooks");
    assert_eq!(set.len(), BATCH3_PLAYBOOK_COUNT);
    assert_eq!(
        stable_output_for_set(&set, PlaybookPlatform::Linux),
        include_str!(
            "../../../../crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt"
        )
    );
}

#[test]
fn linux_and_windows_golden_rendering_is_byte_identical() {
    for (json, golden, label) in [
        (
            EMBEDDED_CARDS_JSON,
            include_str!("../../../../crates/snm-app/src/assistant/playbooks/golden-renders.txt"),
            "original",
        ),
        (
            EMBEDDED_CATALOG_CARDS_JSON,
            include_str!(
                "../../../../crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt"
            ),
            "catalog",
        ),
        (
            EMBEDDED_BASELINE_PURPOSE_CARDS_JSON,
            include_str!(
                "../../../../crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt"
            ),
            "baseline/purpose",
        ),
        (
            EMBEDDED_BATCH3_CARDS_JSON,
            include_str!(
                "../../../../crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt"
            ),
            "batch3",
        ),
    ] {
        let set = load_playbook_cards_json(json)
            .unwrap_or_else(|error| panic!("{label} embedded playbooks do not load: {error}"));
        assert_eq!(
            stable_output_for_set(&set, PlaybookPlatform::Windows),
            golden,
            "Windows rendering changed the existing {label} golden output"
        );
    }
}

#[test]
fn flagged_cards_render_macos_output_in_separate_golden_file() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let mut actual = String::new();
    let mut count = 0_usize;
    for card in set
        .iter()
        .filter(|card| macos_no_program_rules_note_flagged(&card.id))
    {
        count += 1;
        let rendered = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Macos)
            .unwrap_or_else(|error| panic!("{} did not render for macOS: {error}", card.id));
        let _ = writeln!(actual, "=== {} ===", card.id);
        actual.push_str(&stable_rendered_output(&rendered));
    }
    assert_eq!(count, 17);
    assert_eq!(
        actual,
        include_str!("../../../../crates/snm-app/src/assistant/playbooks/macos-golden-renders.txt")
    );
}

#[test]
fn all_embedded_cards_render_parseable_styled_text_with_plain_visible_bytes() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let glossary = crate::assistant::glossary::embedded_glossary().expect("embedded glossary");
    let mut cards_with_links = 0_usize;
    for card in set.iter() {
        let rendered = render_playbook_card(card, &sample_facts(card), PlaybookPlatform::Linux)
            .unwrap_or_else(|error| panic!("{} did not render: {error}", card.id));
        let mut pairs: Vec<(&str, &str)> = vec![
            (rendered.meaning.as_str(), rendered.styled.meaning.as_str()),
            (rendered.why.as_str(), rendered.styled.why.as_str()),
            (
                rendered.if_allowed.as_str(),
                rendered.styled.if_allowed.as_str(),
            ),
            (
                rendered.if_blocked.as_str(),
                rendered.styled.if_blocked.as_str(),
            ),
            (
                rendered.if_ignored.as_str(),
                rendered.styled.if_ignored.as_str(),
            ),
        ];
        pairs.extend(
            rendered
                .steps
                .iter()
                .zip(rendered.styled.steps.iter())
                .map(|(plain, styled)| (plain.as_str(), styled.as_str())),
        );
        pairs.extend(
            rendered
                .adjust
                .iter()
                .zip(rendered.styled.adjust_instructions.iter())
                .map(|(adjust, styled)| (adjust.instruction.as_str(), styled.as_str())),
        );
        assert_eq!(
            rendered.steps.len(),
            rendered.styled.steps.len(),
            "{} styled steps must stay parallel",
            card.id
        );
        assert_eq!(
            rendered.adjust.len(),
            rendered.styled.adjust_instructions.len(),
            "{} styled adjust instructions must stay parallel",
            card.id
        );
        let mut card_links = 0_usize;
        for (plain, markdown) in pairs {
            assert!(
                slint::StyledText::from_markdown(markdown).is_ok(),
                "{} styled markdown must parse: {markdown}",
                card.id
            );
            assert_eq!(
                crate::assistant::glossary::test_support::strip_glossary_markup(markdown),
                *plain,
                "{} styled visible text must equal the approved plain bytes: {markdown}",
                card.id
            );
            card_links += markdown.matches("](glossary:").count();
        }
        for id in &rendered.styled.term_ids {
            assert!(
                glossary.get(id).is_some(),
                "{} references unknown glossary term id {id}",
                card.id
            );
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
                "glossary id {id} must stay link-safe"
            );
        }
        if card_links > 0 {
            cards_with_links += 1;
        }
    }
    assert!(
        cards_with_links > 20,
        "most embedded cards should carry glossary links, got {cards_with_links}"
    );
}

#[test]
fn finding_card_coverage_reports_cardless_kinds() {
    let set = embedded_playbooks().expect("embedded playbooks");
    let present = FindingKind::new("PB-R01").expect("valid kind");
    let missing = FindingKind::new("PB-T99").expect("valid kind");
    assert!(set.missing_finding_cards([&present]).is_empty());
    assert_eq!(
        set.missing_finding_cards([&missing]),
        vec!["PB-T99".to_owned()]
    );
    assert!(playbook_reference_for_finding(&present).is_some());
    assert!(playbook_reference_for_finding(&missing).is_none());
}
