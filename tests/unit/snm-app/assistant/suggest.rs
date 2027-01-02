use super::*;
use crate::assistant::facts::UnixMillis;
use crate::assistant::findings::Severity;
use crate::assistant::playbooks::{ConsequenceLabels, PlaybookAdjust};

fn card(actions: &[&str], suggest: &[&str]) -> RenderedPlaybookCard {
    RenderedPlaybookCard {
        id: "PB-T99".into(),
        title: "title".into(),
        severity_hint: Severity::Medium,
        fires_when: String::new(),
        not_when: String::new(),
        meaning: String::new(),
        why: String::new(),
        consequence_labels: ConsequenceLabels {
            if_allowed: "If allowed",
            if_blocked: "If blocked",
            if_ignored: "If ignored",
        },
        if_allowed: "allowed consequence".into(),
        if_blocked: "blocked consequence".into(),
        if_ignored: "ignored consequence".into(),
        steps: Vec::new(),
        adjust: vec![PlaybookAdjust {
            target: "firewall_rule_editor".into(),
            prefill_keys: Vec::new(),
            actions: actions.iter().map(|action| action.to_string()).collect(),
            instruction: String::new(),
        }],
        evidence: Vec::new(),
        confidence_rule: Default::default(),
        related: Vec::new(),
        false_positive: None,
        suggest: suggest.iter().map(|option| option.to_string()).collect(),
        styled: Default::default(),
    }
}

fn adjusts(card_index: usize, adjust_index: usize, actions: &[&str]) -> SuggestionAdjustInput {
    SuggestionAdjustInput {
        card_index,
        adjust_index,
        actions: actions.iter().map(|action| action.to_string()).collect(),
        program_rule_scoped: true,
    }
}

fn facts(entries: &[(&str, FactValue)]) -> FactMap {
    entries
        .iter()
        .map(|(key, value)| {
            (
                FactKey::new(*key).expect("valid test fact key"),
                value.clone(),
            )
        })
        .collect()
}

fn ids(plan: &AssistantSuggestionSet) -> Vec<&str> {
    plan.options
        .iter()
        .map(|option| option.id.as_str())
        .collect()
}

#[test]
fn legacy_fallback_orders_adjust_actions_then_reserved_and_caps_at_three() {
    let cards = vec![card(&["disable", "delete"], &[])];
    let inputs = vec![adjusts(0, 0, &["disable", "delete"])];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::Rule, &[&empty]);
    assert_eq!(ids(&plan), vec!["disable", "delete", "keep_watching"]);
    assert_eq!(plan.options.len(), MAX_SUGGESTED_NEXT_STEPS);
}

#[test]
fn more_than_three_fallback_options_are_truncated_deterministically() {
    let actions = ["disable", "delete", "update_or_disable"];
    let cards = vec![card(&actions, &[])];
    let inputs = vec![adjusts(0, 0, &actions)];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::Rule, &[&empty]);
    assert_eq!(ids(&plan), actions.to_vec());
    assert_eq!(plan.options.len(), MAX_SUGGESTED_NEXT_STEPS);
}

#[test]
fn duplicate_ids_across_merged_cards_use_the_first_usable_occurrence() {
    let cards = vec![card(&["disable"], &[]), card(&["disable"], &[])];
    let inputs = vec![adjusts(0, 0, &["disable"]), adjusts(1, 1, &["disable"])];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::Rule, &[&empty]);
    assert_eq!(ids(&plan), vec!["disable", "keep_watching", "mute_app"]);
    assert_eq!(plan.options[0].action, AssistantSuggestionAction::Adjust(0));
}

#[test]
fn assistant_settings_actions_use_allowed_consequence_because_they_do_not_block() {
    let actions = [
        "mute_application",
        "edit_sensitivity",
        "edit_assistant_group",
    ];
    let cards = vec![card(&actions, &[])];
    let inputs = vec![adjusts(0, 0, &actions)];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&empty]);
    for action in actions {
        let option = plan
            .options
            .iter()
            .find(|option| option.id == action)
            .expect("assistant settings action rendered");
        assert_eq!(option.consequence, "allowed consequence");
    }
}

#[test]
fn schema_v2_suggest_order_is_honored() {
    let cards = vec![card(
        &["create_block_rule"],
        &["mute_app", "create_block_rule", "keep_watching"],
    )];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&empty]);
    assert_eq!(
        ids(&plan),
        vec!["mute_app", "create_block_rule", "keep_watching"]
    );
}

#[test]
fn destination_scoped_block_rule_label_does_not_claim_application_scope() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let mut input = adjusts(0, 0, &["create_block_rule"]);
    input.program_rule_scoped = false;
    let inputs = vec![input];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&empty]);
    let option = plan
        .options
        .iter()
        .find(|option| option.id == "create_block_rule")
        .expect("destination-scoped block suggestion renders");
    assert_eq!(option.label, "Create block rule");
}

#[test]
fn consequence_lines_match_restrictive_or_nonrestrictive_option() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&empty]);
    assert_eq!(plan.options[0].consequence, "blocked consequence");
    assert_eq!(plan.options[0].consequence_label, "If blocked");
    assert_eq!(plan.options[1].consequence, "allowed consequence");
    assert_eq!(plan.options[1].consequence_label, "If allowed");

    let edit_cards = vec![card(&["edit_path"], &[])];
    let edit_inputs = vec![adjusts(0, 0, &["edit_path"])];
    let edit_plan = suggested_next_steps(&edit_cards, &edit_inputs, SubjectKind::Rule, &[&empty]);
    assert_eq!(edit_plan.options[0].consequence, "blocked consequence");

    let review_cards = vec![card(&["review_scorecard"], &[])];
    let review_inputs = vec![adjusts(0, 0, &["review_scorecard"])];
    let review_plan =
        suggested_next_steps(&review_cards, &review_inputs, SubjectKind::App, &[&empty]);
    assert_eq!(review_plan.options[0].consequence, "allowed consequence");
}

#[test]
fn looks_fine_prior_decision_moves_keep_watching_first_and_is_stated() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let map = facts(&[("decision", FactValue::Integer(0))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert_eq!(ids(&plan)[0], "keep_watching");
    assert_eq!(
        plan.prior_decision_line.as_deref(),
        Some("Previous decision for this app and destination: Looks fine.")
    );
}

#[test]
fn suspicious_prior_decision_moves_restrictive_choice_first() {
    let cards = vec![card(
        &["review_scorecard", "create_block_rule"],
        &["keep_watching", "review_scorecard", "create_block_rule"],
    )];
    let inputs = vec![adjusts(0, 0, &["review_scorecard", "create_block_rule"])];
    let map = facts(&[("decision", FactValue::Integer(1))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert_eq!(ids(&plan)[0], "create_block_rule");
    assert_eq!(
        plan.prior_decision_line.as_deref(),
        Some("Previous decision for this app and destination: Suspicious.")
    );
}

#[test]
fn protected_system_path_never_offers_block_first_and_shows_details_warning() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let map = facts(&[("exe", FactValue::Text("/usr/bin/svchost".into()))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert!(plan.check_details_first);
    assert_ne!(ids(&plan)[0], "create_block_rule");
    assert!(ids(&plan).contains(&"create_block_rule"));
}

#[test]
fn protected_explicit_restrictive_only_list_still_offers_keep_watching_first() {
    let cards = vec![card(&["create_block_rule"], &["create_block_rule"])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let map = facts(&[("exe", FactValue::Text("/usr/bin/systemd".into()))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert_eq!(ids(&plan)[0], "keep_watching");
    assert!(ids(&plan).contains(&"create_block_rule"));
    assert!(plan.check_details_first);
}

#[test]
fn looks_fine_explicit_list_without_keep_watching_still_states_same_choice_first() {
    let cards = vec![card(&["create_block_rule"], &["create_block_rule"])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let map = facts(&[("decision", FactValue::Integer(0))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert_eq!(ids(&plan)[0], "keep_watching");
    assert!(ids(&plan).contains(&"create_block_rule"));
}

#[test]
fn catalog_security_category_triggers_same_safety_rule() {
    let cards = vec![card(&["delete"], &[])];
    let inputs = vec![adjusts(0, 0, &["delete"])];
    let map = facts(&[("catalog_category", FactValue::Text("security".into()))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert!(plan.check_details_first);
    assert_ne!(ids(&plan)[0], "delete");
}

#[test]
fn safety_reorder_wins_over_suspicious_prior_decision() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let map = facts(&[
        ("decision", FactValue::Integer(1)),
        (
            "catalog_category",
            FactValue::Text("operating-system".into()),
        ),
    ]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&map]);
    assert!(plan.check_details_first);
    assert_ne!(ids(&plan)[0], "create_block_rule");
    assert!(plan.prior_decision_line.is_some());
}

#[test]
fn suggestion_context_enriches_exact_item_decision_and_program_catalog_safety() {
    let context = SuggestionItemContext {
        item_key: "risky.app|bad.example".into(),
        app_key: "risky.app".into(),
        exe: "/opt/security/risky".into(),
        catalog_category: "security".into(),
        catalog_protected_path: true,
        decision: 1,
    };
    let mut app_finding = Finding::new(
        crate::assistant::FindingKind::new("PB-T13").expect("valid kind"),
        Severity::Medium,
        crate::assistant::Subject::new(SubjectKind::App, "risky.app|bad.example")
            .expect("valid subject"),
        FactMap::new(),
        UnixMillis(1_000),
        crate::assistant::PlaybookReference::new("PB-T13").expect("valid playbook"),
    );
    enrich_finding_facts_with_suggestion_context(&mut app_finding, std::slice::from_ref(&context));
    assert_eq!(fact_integer(&app_finding.facts, "decision"), Some(1));
    assert_eq!(
        fact_text(&app_finding.facts, "exe"),
        Some("/opt/security/risky")
    );
    assert_eq!(
        fact_text(&app_finding.facts, "catalog_category"),
        Some("security")
    );
    assert_eq!(
        fact_bool(&app_finding.facts, "catalog_protected_path"),
        Some(true)
    );

    let mut rule_facts = FactMap::new();
    rule_facts.insert(
        FactKey::new("program").expect("valid key"),
        FactValue::Text("/opt/security/risky".into()),
    );
    let mut rule_finding = Finding::new(
        crate::assistant::FindingKind::new("PB-R01").expect("valid kind"),
        Severity::Low,
        crate::assistant::Subject::new(SubjectKind::Rule, "rule-1").expect("valid subject"),
        rule_facts,
        UnixMillis(1_000),
        crate::assistant::PlaybookReference::new("PB-R01").expect("valid playbook"),
    );
    enrich_finding_facts_with_suggestion_context(&mut rule_finding, std::slice::from_ref(&context));
    assert_eq!(
        fact_text(&rule_finding.facts, "catalog_category"),
        Some("security")
    );
    assert_eq!(fact_integer(&rule_finding.facts, "decision"), None);
}

#[test]
fn suggestion_context_does_not_enrich_unrelated_program() {
    let context = SuggestionItemContext {
        item_key: "risky.app|bad.example".into(),
        app_key: "risky.app".into(),
        exe: "/opt/security/risky".into(),
        catalog_category: "security".into(),
        catalog_protected_path: false,
        decision: 1,
    };
    let mut rule_facts = FactMap::new();
    rule_facts.insert(
        FactKey::new("program").expect("valid key"),
        FactValue::Text("/opt/other/program".into()),
    );
    let mut rule_finding = Finding::new(
        crate::assistant::FindingKind::new("PB-R01").expect("valid kind"),
        Severity::Low,
        crate::assistant::Subject::new(SubjectKind::Rule, "rule-1").expect("valid subject"),
        rule_facts,
        UnixMillis(1_000),
        crate::assistant::PlaybookReference::new("PB-R01").expect("valid playbook"),
    );
    enrich_finding_facts_with_suggestion_context(&mut rule_finding, std::slice::from_ref(&context));
    assert_eq!(fact_text(&rule_finding.facts, "catalog_category"), None);
}

#[test]
fn app_identity_facts_control_mute_label_for_non_app_subjects() {
    let cards = vec![card(&[], &["mute_app"])];
    let inputs = Vec::new();
    let program = facts(&[("program", FactValue::Text("/opt/risky/risky.app".into()))]);
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::Rule, &[&program]);
    assert_eq!(plan.options[0].label, "Mute for this app");
    assert!(plan.options[0].app_wide);

    let empty = FactMap::new();
    let plan = suggested_next_steps(&cards, &inputs, SubjectKind::Rule, &[&empty]);
    assert_eq!(plan.options[0].label, "Mute this item");
    assert!(!plan.options[0].app_wide);
}

#[test]
fn same_inputs_are_deterministic_regardless_of_fact_insertion_order() {
    let cards = vec![card(&["create_block_rule"], &[])];
    let inputs = vec![adjusts(0, 0, &["create_block_rule"])];
    let forward = facts(&[
        ("decision", FactValue::Integer(0)),
        ("exe", FactValue::Text("/tmp/example".into())),
    ]);
    let reverse = facts(&[
        ("exe", FactValue::Text("/tmp/example".into())),
        ("decision", FactValue::Integer(0)),
    ]);
    assert_eq!(
        suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&forward]),
        suggested_next_steps(&cards, &inputs, SubjectKind::App, &[&reverse])
    );
}
