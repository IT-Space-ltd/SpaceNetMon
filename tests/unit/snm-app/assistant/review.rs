use super::*;
use crate::assistant::facts::{FactKey, FactMap, FactValue};
use crate::assistant::findings::{FindingKind, SubjectKind};
use crate::assistant::playbooks::PlaybookReference;

fn finding(
    kind: &str,
    subject_kind: SubjectKind,
    subject_id: &str,
    severity: Severity,
    first_seen: i64,
) -> Finding {
    Finding::new(
        FindingKind::new(kind).expect("valid finding kind"),
        severity,
        Subject::new(subject_kind, subject_id).expect("valid subject"),
        FactMap::new(),
        UnixMillis(first_seen),
        PlaybookReference::new(kind).expect("valid playbook reference"),
    )
}

#[test]
fn retention_and_presentation_constants_match_the_requirements() {
    assert_eq!(MAX_RETAINED_FINDINGS, 200);
    assert_eq!(MAX_PRESENTED_FINDINGS, 50);
}

#[test]
fn findings_order_by_severity_then_oldest_first_then_stable_key() {
    let low_old = finding("PB-R01", SubjectKind::Rule, "a", Severity::Low, 10);
    let high_new = finding("PB-R02", SubjectKind::Rule, "b", Severity::High, 20);
    let high_old = finding("PB-R03", SubjectKind::Rule, "c", Severity::High, 10);
    let ordered = ordered_findings(vec![low_old.clone(), high_new.clone(), high_old.clone()]);
    assert_eq!(ordered, vec![high_old, high_new, low_old]);
}

#[test]
fn cases_merge_same_subject_and_reject_different_subjects() {
    let first = finding("PB-R01", SubjectKind::Rule, "rule-1", Severity::Low, 100);
    let second = finding("PB-R11", SubjectKind::Rule, "rule-1", Severity::High, 50);
    let mut case = FindingCase::from_finding(first);
    case.add(second).expect("same subject merges");
    assert_eq!(case.severity, Severity::High);
    assert_eq!(case.first_seen, UnixMillis(50));
    assert_eq!(case.findings.len(), 2);

    let other = FindingCase::from_finding(finding(
        "PB-R01",
        SubjectKind::Rule,
        "rule-2",
        Severity::Low,
        100,
    ));
    assert_eq!(case.merge(other), Err(CaseMergeError::SubjectMismatch));
}

#[test]
fn duplicate_findings_merge_deterministically() {
    let mut first = finding("PB-R01", SubjectKind::Rule, "rule-1", Severity::Low, 100);
    first.facts.insert(
        crate::assistant::facts::FactKey::new("hits").expect("valid fact key"),
        crate::assistant::facts::FactValue::Integer(1),
    );
    let mut second = finding("PB-R01", SubjectKind::Rule, "rule-1", Severity::High, 50);
    second.facts.insert(
        crate::assistant::facts::FactKey::new("hits").expect("valid fact key"),
        crate::assistant::facts::FactValue::Integer(3),
    );

    let mut case = FindingCase::from_finding(first);
    case.add(second).expect("duplicate stable key merges");
    assert_eq!(case.findings.len(), 1);
    let merged = &case.findings[0];
    assert_eq!(merged.severity, Severity::High);
    assert_eq!(merged.first_seen, UnixMillis(50));
    assert_eq!(
        merged.facts.values().next(),
        Some(&crate::assistant::facts::FactValue::Integer(3))
    );
}

#[test]
fn findings_for_item_counts_merged_case_findings_and_uses_highest_severity_case() {
    let low = finding(
        "PB-C01",
        SubjectKind::App,
        "browser|bad.example",
        Severity::Low,
        100,
    );
    let high = finding(
        "PB-C02",
        SubjectKind::App,
        "browser|bad.example",
        Severity::High,
        50,
    );
    let unrelated = finding(
        "PB-B04",
        SubjectKind::App,
        "browser|other.example",
        Severity::Medium,
        10,
    );
    let cases = review_cases(vec![low, high.clone(), unrelated]).expect("cases merge");
    let summary = findings_for_item(Some(&cases), true, "browser|bad.example")
        .expect("matching item summary");
    assert_eq!(summary.count, 2);
    assert_eq!(summary.max_severity, Severity::High);
    assert_eq!(summary.first_case_id, high.stable_key().as_str());
}

#[test]
fn findings_for_item_is_empty_without_review_when_disabled_or_for_non_item_subjects() {
    assert!(findings_for_item(None, true, "browser|bad.example").is_none());
    let app_case = finding(
        "PB-C01",
        SubjectKind::App,
        "browser|bad.example",
        Severity::Medium,
        100,
    );
    let cases = review_cases(vec![app_case]).expect("cases merge");
    assert!(findings_for_item(Some(&cases), false, "browser|bad.example").is_none());
    assert!(findings_for_item(Some(&cases), true, "browser|missing.example").is_none());

    let system_case = finding("PB-T28", SubjectKind::System, "system", Severity::High, 100);
    let cases = review_cases(vec![system_case]).expect("cases merge");
    assert!(findings_for_item(Some(&cases), true, "browser|bad.example").is_none());
}

#[test]
fn item_findings_index_contains_only_app_item_case_targets() {
    let target = finding(
        "PB-C01",
        SubjectKind::App,
        "browser|bad.example",
        Severity::Medium,
        100,
    );
    let system = finding("PB-T28", SubjectKind::System, "system", Severity::High, 100);
    let cases = review_cases(vec![target.clone(), system]).expect("cases merge");
    let index = item_findings_index(&cases);
    assert_eq!(index.len(), 1);
    let summary = index
        .get("browser|bad.example")
        .expect("app item target is indexed");
    assert_eq!(summary.count, 1);
    assert_eq!(summary.first_case_id, target.stable_key().as_str());
}

#[test]
fn device_findings_index_contains_only_device_subject_case_targets() {
    let low = finding(
        "PB-N01",
        SubjectKind::Device,
        "mac:aa:bb:cc:dd:ee:ff",
        Severity::Low,
        100,
    );
    let high = finding(
        "PB-N03",
        SubjectKind::Device,
        "mac:aa:bb:cc:dd:ee:ff",
        Severity::High,
        50,
    );
    let app = finding(
        "PB-C01",
        SubjectKind::App,
        "browser|bad.example",
        Severity::Medium,
        10,
    );
    let cases = review_cases(vec![low, high.clone(), app]).expect("cases merge");
    let index = device_findings_index(&cases);
    assert_eq!(index.len(), 1);
    let summary = index
        .get("mac:aa:bb:cc:dd:ee:ff")
        .expect("device target is indexed");
    assert_eq!(summary.count, 2);
    assert_eq!(summary.max_severity, Severity::High);
    assert_eq!(summary.first_case_id, high.stable_key().as_str());
}

#[test]
fn device_findings_index_fans_out_composite_device_facts_to_both_devices() {
    let mut composite = finding(
        "PB-N04",
        SubjectKind::Device,
        "address-conflict:192.0.2.8:device-a:device-b",
        Severity::Medium,
        100,
    );
    for (key, value) in [("device_id", "device-a"), ("other_device_id", "device-b")] {
        composite.facts.insert(
            FactKey::new(key).expect("valid fact key"),
            FactValue::Text(value.to_string()),
        );
    }
    let direct = finding("PB-N05", SubjectKind::Device, "device-a", Severity::Low, 50);
    let cases = review_cases(vec![composite.clone(), direct.clone()]).expect("cases merge");
    let index = device_findings_index(&cases);

    assert!(!index.contains_key("address-conflict:192.0.2.8:device-a:device-b"));
    let first = index
        .get("device-a")
        .expect("first composite device is indexed");
    assert_eq!(first.count, 2);
    assert_eq!(first.max_severity, Severity::Medium);
    assert_eq!(first.first_case_id, composite.stable_key().as_str());
    assert_eq!(
        first.case_ids,
        vec![
            composite.stable_key().as_str().to_string(),
            direct.stable_key().as_str().to_string()
        ]
    );
    let second = index
        .get("device-b")
        .expect("second composite device is indexed");
    assert_eq!(second.count, 1);
    assert_eq!(second.max_severity, Severity::Medium);
    assert_eq!(second.first_case_id, composite.stable_key().as_str());
    assert_eq!(
        second.case_ids,
        vec![composite.stable_key().as_str().to_string()]
    );
}

#[test]
fn prune_removed_cases_from_findings_indexes_removes_item_and_device_badges() {
    let summary = |case_id: &str| ItemFindingsSummary {
        count: 1,
        max_severity: Severity::Medium,
        first_case_id: case_id.to_string(),
        case_ids: vec![case_id.to_string()],
    };
    let mut item_findings = BTreeMap::from([
        ("item-removed".to_string(), summary("case-removed")),
        ("item-kept".to_string(), summary("case-kept")),
    ]);
    let mut device_findings = BTreeMap::from([
        ("device-removed".to_string(), summary("case-removed")),
        ("device-kept".to_string(), summary("case-kept")),
    ]);
    prune_removed_cases_from_findings_indexes(
        &mut item_findings,
        &mut device_findings,
        &BTreeSet::from(["case-removed".to_string()]),
    );

    assert!(!item_findings.contains_key("item-removed"));
    assert!(!device_findings.contains_key("device-removed"));
    assert!(item_findings.contains_key("item-kept"));
    assert!(device_findings.contains_key("device-kept"));
}

#[test]
fn retention_cap_is_applied_before_case_presentation() {
    let findings = (0..205)
        .map(|index| {
            finding(
                "PB-R01",
                SubjectKind::Rule,
                &format!("rule-{index:03}"),
                if index == 204 {
                    Severity::High
                } else {
                    Severity::Low
                },
                index,
            )
        })
        .collect::<Vec<_>>();
    let retained = retain_findings(findings, MAX_RETAINED_FINDINGS);
    assert_eq!(retained.len(), MAX_RETAINED_FINDINGS);
    assert_eq!(retained[0].severity, Severity::High);

    let states = finding_states_for_persistence(&retained, UnixMillis(10_000));
    assert_eq!(states.len(), MAX_RETAINED_FINDINGS);
    assert!(
        states
            .iter()
            .all(|state| state.last_seen == UnixMillis(10_000))
    );

    let cases = review_cases(retained).expect("cases merge");
    assert!(presented_cases(&cases).len() <= MAX_PRESENTED_FINDINGS);
}

#[test]
fn case_merge_error_display_is_user_explainable() {
    assert_eq!(
        CaseMergeError::SubjectMismatch.to_string(),
        "cannot merge findings for different subjects"
    );
}

#[test]
fn findings_for_item_uses_the_highest_severity_across_same_subject_cases() {
    let subject = "browser|bad.example";
    let mut low = FindingCase::from_finding(finding(
        "PB-C01",
        SubjectKind::App,
        subject,
        Severity::Low,
        100,
    ));
    low.add(finding(
        "PB-C01",
        SubjectKind::App,
        subject,
        Severity::Low,
        80,
    ))
    .expect("duplicate finding merges");
    low.add(finding(
        "PB-C03",
        SubjectKind::App,
        subject,
        Severity::Low,
        90,
    ))
    .expect("distinct same-subject finding is retained");
    assert_eq!(low.findings.len(), 2);
    let high = FindingCase::from_finding(finding(
        "PB-C02",
        SubjectKind::App,
        subject,
        Severity::High,
        50,
    ));
    let cases = vec![low, high];
    let summary = findings_for_item(Some(&cases), true, subject).expect("matching item summary");
    assert_eq!(summary.count, 3);
    assert_eq!(summary.max_severity, Severity::High);
    assert_eq!(summary.case_ids.len(), 2);
}
