use super::*;

fn summary(count: usize, severity: Severity, case_id: &str) -> ItemFindingsSummary {
    ItemFindingsSummary {
        count,
        max_severity: severity,
        first_case_id: case_id.into(),
        case_ids: vec![case_id.into()],
    }
}

#[test]
fn row_badge_uses_exact_count_form_and_highest_severity_text() {
    let badge = badge_from_summary(&summary(3, Severity::High, "case-a"))
        .expect("non-empty summary produces a badge");
    assert_eq!(badge.count_text, "3 findings");
    assert_eq!(badge.severity_text, "High");
    assert_eq!(badge.severity_rank, 2);
    assert_eq!(badge.case_id, "case-a");
    assert_eq!(findings_count_text(1), "1 findings");
}

#[test]
fn row_badge_is_hidden_for_empty_or_disabled_results() {
    let mut findings = BTreeMap::new();
    findings.insert(
        "app|host".to_string(),
        summary(1, Severity::Medium, "case-a"),
    );
    assert!(badge_for_item(Some(&findings), false, "app|host").is_none());
    assert!(badge_for_item(None, true, "app|host").is_none());
    assert!(badge_for_item(Some(&findings), true, "app|missing").is_none());
    assert!(badge_from_summary(&summary(0, Severity::High, "case-a")).is_none());
    assert!(badge_from_summary(&summary(1, Severity::High, "")).is_none());
}

#[test]
fn row_badge_targets_the_first_case_id() {
    let badge = badge_from_summary(&summary(2, Severity::Low, "PB-C01%7Capp%7Chost"))
        .expect("non-empty summary produces a badge");
    assert_eq!(badge.case_id, "PB-C01%7Capp%7Chost");
}
