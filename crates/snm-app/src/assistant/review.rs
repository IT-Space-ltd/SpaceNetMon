use super::facts::UnixMillis;
use super::findings::{Finding, Severity, Subject, SubjectKind};
use super::store::AssistantFindingState;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

pub const MAX_RETAINED_FINDINGS: usize = 200;
pub const MAX_PRESENTED_FINDINGS: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaseMergeError {
    SubjectMismatch,
}

impl Display for CaseMergeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SubjectMismatch => {
                formatter.write_str("cannot merge findings for different subjects")
            }
        }
    }
}

impl Error for CaseMergeError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingCase {
    pub subject: Subject,
    pub findings: Vec<Finding>,
    pub severity: Severity,
    pub first_seen: UnixMillis,
}

impl FindingCase {
    pub fn from_finding(finding: Finding) -> Self {
        Self {
            subject: finding.subject.clone(),
            severity: finding.severity,
            first_seen: finding.first_seen,
            findings: vec![finding],
        }
    }

    pub fn add(&mut self, finding: Finding) -> Result<(), CaseMergeError> {
        if finding.subject != self.subject {
            return Err(CaseMergeError::SubjectMismatch);
        }
        if let Some(existing) = self
            .findings
            .iter_mut()
            .find(|existing| existing.stable_key() == finding.stable_key())
        {
            merge_duplicate_finding(existing, finding);
        } else {
            self.findings.push(finding);
        }
        self.rebuild_summary();
        Ok(())
    }

    pub fn merge(&mut self, other: Self) -> Result<(), CaseMergeError> {
        if other.subject != self.subject {
            return Err(CaseMergeError::SubjectMismatch);
        }
        for finding in other.findings {
            self.add(finding)?;
        }
        Ok(())
    }

    fn rebuild_summary(&mut self) {
        self.findings.sort_by(compare_findings);
        self.severity = self
            .findings
            .iter()
            .map(|finding| finding.severity)
            .max()
            .unwrap_or(Severity::Low);
        self.first_seen = self
            .findings
            .iter()
            .map(|finding| finding.first_seen)
            .min()
            .unwrap_or_default();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemFindingsSummary {
    pub count: usize,
    pub max_severity: Severity,
    pub first_case_id: String,
}

pub fn findings_for_item(
    latest_completed_review: Option<&[FindingCase]>,
    assistant_enabled: bool,
    item_key: &str,
) -> Option<ItemFindingsSummary> {
    if !assistant_enabled || item_key.is_empty() {
        return None;
    }
    let cases = latest_completed_review?;
    let mut count = 0_usize;
    let mut max_severity: Option<Severity> = None;
    let mut first_case_id: Option<String> = None;
    for case in cases {
        if case.subject.kind != SubjectKind::App || case.subject.id != item_key {
            continue;
        }
        count = count.saturating_add(case.findings.len());
        max_severity =
            Some(max_severity.map_or(case.severity, |current| current.max(case.severity)));
        if first_case_id.is_none() {
            first_case_id = case
                .findings
                .first()
                .map(|finding| finding.stable_key().as_str().to_string());
        }
    }
    if count == 0 {
        return None;
    }
    Some(ItemFindingsSummary {
        count,
        max_severity: max_severity?,
        first_case_id: first_case_id?,
    })
}

pub(crate) fn item_findings_index(cases: &[FindingCase]) -> BTreeMap<String, ItemFindingsSummary> {
    let item_keys = cases
        .iter()
        .filter(|case| case.subject.kind == SubjectKind::App)
        .map(|case| case.subject.id.clone())
        .collect::<BTreeSet<_>>();
    item_keys
        .into_iter()
        .filter_map(|item_key| {
            findings_for_item(Some(cases), true, &item_key).map(|summary| (item_key, summary))
        })
        .collect()
}

pub fn compare_findings(left: &Finding, right: &Finding) -> Ordering {
    right
        .severity
        .cmp(&left.severity)
        .then_with(|| left.first_seen.cmp(&right.first_seen))
        .then_with(|| left.stable_key().cmp(&right.stable_key()))
}

pub fn compare_cases(left: &FindingCase, right: &FindingCase) -> Ordering {
    right
        .severity
        .cmp(&left.severity)
        .then_with(|| left.first_seen.cmp(&right.first_seen))
        .then_with(|| {
            left.subject
                .canonical_fragment()
                .cmp(&right.subject.canonical_fragment())
        })
}

pub fn ordered_findings(findings: impl IntoIterator<Item = Finding>) -> Vec<Finding> {
    let mut ordered: Vec<Finding> = findings.into_iter().collect();
    ordered.sort_by(compare_findings);
    ordered
}

pub fn retain_findings(findings: impl IntoIterator<Item = Finding>, limit: usize) -> Vec<Finding> {
    let mut ordered = ordered_findings(findings);
    ordered.truncate(limit);
    ordered
}

pub fn merge_into_cases(
    findings: impl IntoIterator<Item = Finding>,
) -> Result<Vec<FindingCase>, CaseMergeError> {
    let mut grouped: BTreeMap<String, FindingCase> = BTreeMap::new();
    for finding in findings {
        let key = finding.subject.canonical_fragment();
        if let Some(case) = grouped.get_mut(&key) {
            case.add(finding)?;
        } else {
            grouped.insert(key, FindingCase::from_finding(finding));
        }
    }
    let mut cases: Vec<FindingCase> = grouped.into_values().collect();
    cases.sort_by(compare_cases);
    Ok(cases)
}

pub fn review_cases(
    findings: impl IntoIterator<Item = Finding>,
) -> Result<Vec<FindingCase>, CaseMergeError> {
    merge_into_cases(retain_findings(findings, MAX_RETAINED_FINDINGS))
}

pub fn presented_cases(cases: &[FindingCase]) -> &[FindingCase] {
    let end = cases.len().min(MAX_PRESENTED_FINDINGS);
    &cases[..end]
}

pub fn finding_states_for_persistence(
    findings: &[Finding],
    last_seen: UnixMillis,
) -> Vec<AssistantFindingState> {
    retain_findings(findings.iter().cloned(), MAX_RETAINED_FINDINGS)
        .into_iter()
        .map(|finding| AssistantFindingState {
            finding_key: finding.stable_key(),
            first_seen: finding.first_seen,
            last_seen,
        })
        .collect()
}

fn merge_duplicate_finding(existing: &mut Finding, incoming: Finding) {
    existing.severity = existing.severity.max(incoming.severity);
    existing.first_seen = existing.first_seen.min(incoming.first_seen);
    let playbook_id = incoming.playbook_id;
    for (key, value) in incoming.facts {
        match existing.facts.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(value);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if value > *entry.get() {
                    entry.insert(value);
                }
            }
        }
    }
    if playbook_id < existing.playbook_id {
        existing.playbook_id = playbook_id;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::FactMap;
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
}
