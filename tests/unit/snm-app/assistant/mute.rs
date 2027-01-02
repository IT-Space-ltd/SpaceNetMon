use super::*;
use crate::assistant::facts::{FactKey, UnixMillis};
use crate::assistant::findings::{FindingKind, Severity, Subject};
use crate::assistant::playbooks::PlaybookReference;

fn finding(subject_kind: SubjectKind, subject: &str) -> Finding {
    Finding::new(
        FindingKind::new("PB-T13").expect("valid kind"),
        Severity::Medium,
        Subject::new(subject_kind, subject).expect("valid subject"),
        FactMap::new(),
        UnixMillis(1_000),
        PlaybookReference::new("PB-T13").expect("valid playbook"),
    )
}

fn insert_text(finding: &mut Finding, key: &str, value: &str) {
    finding.facts.insert(
        FactKey::new(key).expect("valid fact key"),
        FactValue::Text(value.to_string()),
    );
}

#[test]
fn canonical_keys_use_scorecard_like_normalized_basenames() {
    assert_eq!(canonical_app_mute_key(r"C:\Apps\Firefox.EXE"), "firefox");
    assert_eq!(canonical_app_mute_key("/opt/Example App"), "example app");
    assert_eq!(canonical_app_mute_key(""), "");
    assert!(canonical_app_mute_key(&"é".repeat(200)).len() <= MAX_APP_MUTE_KEY_BYTES);
}

#[test]
fn scorecard_subject_and_item_key_correlate_across_destinations() {
    let first = finding(SubjectKind::App, "risky.app|bad.example");
    let second = finding(SubjectKind::App, "risky.app|other.example");
    assert_eq!(primary_app_mute_key(&first).as_deref(), Some("risky.app"));
    let muted = BTreeSet::from(["risky.app".to_string()]);
    assert!(finding_matches_muted_app(&first, &muted));
    assert!(finding_matches_muted_app(&second, &muted));
}

#[test]
fn rule_fact_paths_correlate_only_by_exact_normalized_basename() {
    let mut rule = finding(SubjectKind::Rule, "rule-1");
    insert_text(&mut rule, "program", "/opt/risky/risky.app");
    insert_text(&mut rule, "program_script", "/opt/risky/helper.py");
    assert_eq!(primary_app_mute_key(&rule).as_deref(), Some("risky.app"));
    let candidates = finding_app_key_candidates(&rule);
    assert!(candidates.contains("risky.app"));
    assert!(candidates.contains("helper.py"));
    assert!(finding_matches_muted_app(
        &rule,
        &BTreeSet::from(["risky.app".to_string()])
    ));
    assert!(!finding_matches_muted_app(
        &rule,
        &BTreeSet::from(["risky".to_string()])
    ));
}

#[test]
fn generic_application_placeholder_is_not_a_mute_identity() {
    let mut rule = finding(SubjectKind::Rule, "rule-1");
    insert_text(&mut rule, "app", "any application");
    assert_eq!(primary_app_mute_key(&rule), None);
    assert!(finding_app_key_candidates(&rule).is_empty());

    let unknown_item = finding(SubjectKind::App, "unknown|bad.example");
    assert_eq!(primary_app_mute_key(&unknown_item), None);
    assert!(finding_app_key_candidates(&unknown_item).is_empty());
}
