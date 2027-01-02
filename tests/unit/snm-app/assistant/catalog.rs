use super::*;
use crate::assistant::facts::{FactCollectorInput, collect_facts};
use crate::scorecard::{FactorHit, PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreResult, ScoredItem};

const NOW: i64 = 1_800_000_000_000;

fn scored_item() -> ScoredItem {
    ScoredItem {
        item_key: "example|unexpected.example".into(),
        app_key: "example".into(),
        host_key: "unexpected.example".into(),
        app_name: "Example App".into(),
        exe: "/opt/example/bin/example".into(),
        destination: "unexpected.example".into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "US".into(),
        asn: "Example ASN".into(),
        service: "https".into(),
        catalog_category: "productivity".into(),
        catalog_entry_name: "example-entry".into(),
        catalog_expected_domain_suffixes: vec!["example.com".into()],
        catalog_linked_service_domain_suffixes: Default::default(),
        catalog_protected_path: false,
        catalog_file_name_match: true,
        catalog_dual_use: false,
        catalog_install_folders: vec!["/opt/example".into()],
        catalog_location_hint_count: 1,
        catalog_unresolved_location_hint_count: 0,
        catalog_background_class: String::new(),
        catalog_domain_purpose_tags: Vec::new(),
        active_now: true,
        active_leaves_computer: true,
        active_outbound_initiation_observed: true,
        is_local: false,
        first_seen: NOW / 1000 - 100,
        last_seen: NOW / 1000,
        conn: crate::models::Connection::default(),
        result: ScoreResult {
            rule_score: 10,
            attention_score: 10,
            band: ScoreBand::Low,
            hits: vec![FactorHit {
                id: "S01",
                points: 10,
                text: "test factor".into(),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "ready".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: String::new(),
        features: [0.0; PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    }
}

fn evaluate_items(items: &[ScoredItem]) -> CatalogEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(items),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_catalog(&snapshot, CatalogEvalContext::default())
}

fn catalog_finding<'a>(evaluation: &'a CatalogEvaluation, kind: &str) -> Option<&'a Finding> {
    evaluation
        .findings
        .iter()
        .find(|finding| finding.kind.as_str() == kind)
}

fn fact_text(finding: &Finding, key: &str) -> Option<String> {
    finding.facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() == key {
            match value {
                FactValue::Text(value) => Some(value.clone()),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn fact_bool(finding: &Finding, key: &str) -> Option<bool> {
    finding.facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() == key {
            match value {
                FactValue::Boolean(value) => Some(*value),
                _ => None,
            }
        } else {
            None
        }
    })
}

#[test]
fn c01_fires_only_for_nonsecurity_catalog_destination_outside_expected_list() {
    let item = scored_item();
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C01").expect("outside destination fires");
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(finding.subject.id, "example|unexpected.example");
    assert_eq!(fact_text(finding, "app"), Some("Example App".into()));
    assert_eq!(fact_text(finding, "entry"), Some("example-entry".into()));
    assert_eq!(
        fact_text(finding, "destination"),
        Some("unexpected.example".into())
    );
    assert!(catalog_finding(&evaluation, "PB-C06").is_none());

    for host in ["example.com", "cdn.example.com", "CDN.EXAMPLE.COM."] {
        let mut expected = scored_item();
        expected.item_key = format!("example|{host}");
        expected.host_key = host.into();
        expected.destination = host.into();
        assert!(
            catalog_finding(&evaluate_items(&[expected]), "PB-C01").is_none(),
            "exact or dot-boundary host {host} is on the expected list"
        );
    }

    let mut no_list = scored_item();
    no_list.catalog_expected_domain_suffixes.clear();
    assert!(catalog_finding(&evaluate_items(&[no_list]), "PB-C01").is_none());

    let mut looks_fine = scored_item();
    looks_fine.decision = 0;
    assert!(catalog_finding(&evaluate_items(&[looks_fine]), "PB-C01").is_none());

    let mut lookalike = scored_item();
    lookalike.item_key = "example|badexample.com".into();
    lookalike.host_key = "badexample.com".into();
    lookalike.destination = "badexample.com".into();
    assert!(
        catalog_finding(&evaluate_items(&[lookalike]), "PB-C01").is_some(),
        "a string lookalike without a dot boundary is outside the expected list"
    );
}

#[test]
fn c06_replaces_c01_for_same_security_row_and_has_its_own_not_whens() {
    let mut item = scored_item();
    item.catalog_category = "security".into();
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C06").expect("security mismatch fires");
    assert_eq!(finding.severity, Severity::Medium);
    assert!(
        catalog_finding(&evaluation, "PB-C01").is_none(),
        "PB-C06 suppresses PB-C01 for the same security-category row"
    );

    let mut expected = item.clone();
    expected.host_key = "cdn.example.com".into();
    expected.destination = expected.host_key.clone();
    expected.item_key = format!("example|{}", expected.host_key);
    let evaluation = evaluate_items(&[expected]);
    assert!(catalog_finding(&evaluation, "PB-C06").is_none());
    assert!(catalog_finding(&evaluation, "PB-C01").is_none());

    let mut no_list = item.clone();
    no_list.catalog_expected_domain_suffixes.clear();
    assert!(catalog_finding(&evaluate_items(&[no_list]), "PB-C06").is_none());

    let mut looks_fine = item;
    looks_fine.decision = 0;
    assert!(catalog_finding(&evaluate_items(&[looks_fine]), "PB-C06").is_none());
}

#[test]
fn linked_service_domains_suppress_c01_and_c06_exact_or_dot_boundary_only() {
    for security in [false, true] {
        let kind = if security { "PB-C06" } else { "PB-C01" };
        for host in [
            "service.example",
            "cdn.service.example",
            "deep.cdn.service.example",
            "CDN.SERVICE.EXAMPLE.",
        ] {
            let mut item = scored_item();
            if security {
                item.catalog_category = "security".into();
            }
            item.catalog_linked_service_domain_suffixes = vec!["service.example".into()].into();
            item.item_key = format!("example|{host}");
            item.host_key = host.into();
            item.destination = host.into();
            let evaluation = evaluate_items(&[item]);
            assert!(
                catalog_finding(&evaluation, "PB-C01").is_none(),
                "linked exact/dot-boundary host {host} must not fire PB-C01"
            );
            assert!(
                catalog_finding(&evaluation, "PB-C06").is_none(),
                "linked exact/dot-boundary host {host} must not fire PB-C06"
            );
        }

        for host in ["badservice.example", "service.example.evil", "example"] {
            let mut item = scored_item();
            if security {
                item.catalog_category = "security".into();
            }
            item.catalog_linked_service_domain_suffixes = vec!["service.example".into()].into();
            item.item_key = format!("example|{host}");
            item.host_key = host.into();
            item.destination = host.into();
            let evaluation = evaluate_items(&[item]);
            assert!(
                catalog_finding(&evaluation, kind).is_some(),
                "non-dot-boundary or parent host {host} still fires {kind}"
            );
        }
    }
}

#[test]
fn linked_service_domains_are_suppress_only_and_empty_links_keep_existing_output() {
    let item = scored_item();
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C01").expect("no links leave PB-C01 unchanged");
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(fact_text(finding, "entry"), Some("example-entry".into()));
    assert_eq!(
        fact_text(finding, "destination"),
        Some("unexpected.example".into())
    );
    assert_eq!(evaluation.findings.len(), 1);

    let mut nonmatching_link = item.clone();
    nonmatching_link.catalog_linked_service_domain_suffixes =
        vec!["unrelated.example".into()].into();
    let with_nonmatching_link = evaluate_items(&[nonmatching_link]);
    assert_eq!(
        with_nonmatching_link.findings, evaluation.findings,
        "a nonmatching link must leave the complete evaluator output unchanged"
    );

    let mut listless = scored_item();
    listless.catalog_expected_domain_suffixes.clear();
    listless.catalog_linked_service_domain_suffixes = vec!["unexpected.example".into()].into();
    let evaluation = evaluate_items(&[listless]);
    assert!(
        catalog_finding(&evaluation, "PB-C01").is_none(),
        "a linked destination must not create a finding for an entry with no expected list"
    );
    assert!(catalog_finding(&evaluation, "PB-C06").is_none());
}

#[test]
fn c03_fires_for_unlisted_folder_and_not_listed_missing_or_protected_cases() {
    let mut item = scored_item();
    item.exe = "/tmp/portable/example".into();
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C03").expect("unlisted folder fires");
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(fact_text(finding, "folder"), Some("/tmp/portable".into()));
    assert_eq!(fact_text(finding, "exe"), Some(item.exe.clone()));

    let inside = scored_item();
    assert!(catalog_finding(&evaluate_items(&[inside]), "PB-C03").is_none());

    let mut no_hints = scored_item();
    no_hints.exe = "/tmp/portable/example".into();
    no_hints.catalog_location_hint_count = 0;
    no_hints.catalog_install_folders.clear();
    assert!(catalog_finding(&evaluate_items(&[no_hints]), "PB-C03").is_none());

    let mut protected = scored_item();
    protected.exe = "/tmp/portable/example".into();
    protected.catalog_protected_path = true;
    assert!(catalog_finding(&evaluate_items(&[protected]), "PB-C03").is_none());

    let mut not_file_name_match = scored_item();
    not_file_name_match.exe = "/tmp/portable/example".into();
    not_file_name_match.catalog_file_name_match = false;
    assert!(
        catalog_finding(&evaluate_items(&[not_file_name_match]), "PB-C03").is_none(),
        "alias, bundle, or service-only identity must not be presented as a file-name match"
    );

    let mut looks_fine = scored_item();
    looks_fine.exe = "/tmp/portable/example".into();
    looks_fine.decision = 0;
    assert!(catalog_finding(&evaluate_items(&[looks_fine]), "PB-C03").is_none());

    let mut unresolved = scored_item();
    unresolved.exe = "/tmp/portable/example".into();
    unresolved.catalog_unresolved_location_hint_count = 1;
    assert!(
        catalog_finding(&evaluate_items(&[unresolved]), "PB-C03").is_none(),
        "an unexpanded hint cannot prove absence from the complete list"
    );

    let mut traversal = scored_item();
    traversal.exe = "/opt/example/../example/bin/example".into();
    assert!(
        catalog_finding(&evaluate_items(&[traversal]), "PB-C03").is_none(),
        "a traversal-shaped executable path cannot prove either inside or outside lexically"
    );
}

#[test]
fn c03_uses_path_component_boundaries_not_string_prefixes() {
    let mut item = scored_item();
    item.exe = "/opt/example-other/bin/example".into();
    assert!(catalog_finding(&evaluate_items(&[item]), "PB-C03").is_some());

    let mut nested = scored_item();
    nested.exe = "/opt/example/tools/bin/example".into();
    assert!(catalog_finding(&evaluate_items(&[nested]), "PB-C03").is_none());
}

#[test]
fn c04_fires_for_active_dual_use_outbound_and_not_same_computer_inactive_or_approved_rows() {
    let mut item = scored_item();
    item.catalog_dual_use = true;
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C04").expect("active dual-use fires");
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(fact_bool(finding, "active_now"), Some(true));
    assert_eq!(
        fact_bool(finding, "active_outbound_initiation_observed"),
        Some(true)
    );

    let mut inactive = item.clone();
    inactive.active_now = false;
    assert!(catalog_finding(&evaluate_items(&[inactive]), "PB-C04").is_none());

    let mut stays_on_computer = item.clone();
    stays_on_computer.active_leaves_computer = false;
    assert!(catalog_finding(&evaluate_items(&[stays_on_computer]), "PB-C04").is_none());

    let mut accepted_inbound_shape = item.clone();
    accepted_inbound_shape.active_outbound_initiation_observed = false;
    assert!(
        catalog_finding(&evaluate_items(&[accepted_inbound_shape]), "PB-C04").is_none(),
        "an established accepted-inbound socket has no positive outbound-initiation evidence"
    );

    let mut private_lan = item.clone();
    private_lan.is_local = true;
    assert!(
        catalog_finding(&evaluate_items(&[private_lan]), "PB-C04").is_some(),
        "private LAN classification is not same-computer evidence and must not suppress"
    );

    let mut not_dual = item.clone();
    not_dual.catalog_dual_use = false;
    assert!(catalog_finding(&evaluate_items(&[not_dual]), "PB-C04").is_none());

    let mut looks_fine = item;
    looks_fine.decision = 0;
    assert!(catalog_finding(&evaluate_items(&[looks_fine]), "PB-C04").is_none());
}

#[test]
fn c05_fires_for_current_remote_access_connection_and_not_same_computer_inactive_or_approved_rows()
{
    let mut item = scored_item();
    item.catalog_category = "remote-access".into();
    let evaluation = evaluate_items(std::slice::from_ref(&item));
    let finding = catalog_finding(&evaluation, "PB-C05").expect("current remote access fires");
    assert_eq!(finding.severity, Severity::Low);

    let mut inactive = item.clone();
    inactive.active_now = false;
    assert!(catalog_finding(&evaluate_items(&[inactive]), "PB-C05").is_none());

    let mut stays_on_computer = item.clone();
    stays_on_computer.active_leaves_computer = false;
    assert!(catalog_finding(&evaluate_items(&[stays_on_computer]), "PB-C05").is_none());

    let mut no_outbound_initiation_evidence = item.clone();
    no_outbound_initiation_evidence.active_outbound_initiation_observed = false;
    assert!(
        catalog_finding(
            &evaluate_items(&[no_outbound_initiation_evidence]),
            "PB-C05"
        )
        .is_some(),
        "PB-C05 requires an active connection, not proof of outbound initiation"
    );

    let mut private_lan = item.clone();
    private_lan.is_local = true;
    assert!(
        catalog_finding(&evaluate_items(&[private_lan]), "PB-C05").is_some(),
        "private LAN classification is not same-computer evidence and must not suppress"
    );

    let mut other_category = item.clone();
    other_category.catalog_category = "productivity".into();
    assert!(catalog_finding(&evaluate_items(&[other_category]), "PB-C05").is_none());

    let mut looks_fine = item;
    looks_fine.decision = 0;
    assert!(catalog_finding(&evaluate_items(&[looks_fine]), "PB-C05").is_none());
}

#[test]
fn catalog_evaluation_is_deterministic_for_scorecard_input_order() {
    let mut dual_use = scored_item();
    dual_use.catalog_dual_use = true;
    dual_use.catalog_category = "remote-access".into();

    let mut security = scored_item();
    security.item_key = "security-app|unexpected.example".into();
    security.app_key = "security-app".into();
    security.app_name = "Security App".into();
    security.catalog_category = "security".into();
    security.catalog_entry_name = "security-entry".into();

    let forward = evaluate_items(&[dual_use.clone(), security.clone()]);
    let reverse = evaluate_items(&[security.clone(), dual_use.clone()]);
    assert_eq!(
        forward, reverse,
        "the same scorecard facts must produce byte-identical catalog findings in any input order"
    );
    assert_eq!(
        forward,
        evaluate_items(&[dual_use, security]),
        "repeated evaluation of the same facts must remain deterministic"
    );
}

#[test]
fn catalog_first_seen_is_reused_and_rows_are_subject_stable() {
    let item = scored_item();
    let items = [item];
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let first = evaluate_catalog(&snapshot, CatalogEvalContext::default());
    let finding = catalog_finding(&first, "PB-C01").expect("finding exists");
    let prior_seen = UnixMillis(1234);
    let prior = BTreeMap::from([(finding.stable_key(), prior_seen)]);
    let with_prior = evaluate_catalog(
        &snapshot,
        CatalogEvalContext {
            prior_first_seen: Some(&prior),
        },
    );
    assert_eq!(
        catalog_finding(&with_prior, "PB-C01")
            .expect("finding remains")
            .first_seen,
        prior_seen
    );
}

#[test]
fn additive_catalog_facts_have_not_entered_item_context_or_preference_features() {
    let context_source = include_str!("../../../../crates/snm-app/src/scorecard/context.rs");
    let model_source = include_str!("../../../../crates/snm-app/src/scorecard/model.rs");
    for forbidden in [
        "catalog_dual_use",
        "catalog_file_name_match",
        "catalog_install_folders",
        "catalog_location_hint_count",
        "catalog_unresolved_location_hint_count",
        "catalog_background_class",
        "catalog_domain_purpose_tags",
        "catalog_publisher_profile",
        "active_now",
        "active_leaves_computer",
        "active_outbound_initiation_observed",
    ] {
        assert!(
            !context_source.contains(forbidden),
            "{forbidden} must stay out of ItemContext"
        );
        assert!(
            !model_source.contains(forbidden),
            "{forbidden} must stay out of preference features/model inputs"
        );
    }
}
