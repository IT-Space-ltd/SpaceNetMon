use super::facts::{FactKey, FactValue, UnixMillis};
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
    pub case_ids: Vec<String>,
}

fn findings_for_subject(
    latest_completed_review: Option<&[FindingCase]>,
    assistant_enabled: bool,
    kind: SubjectKind,
    subject_id: &str,
) -> Option<ItemFindingsSummary> {
    if !assistant_enabled || subject_id.is_empty() {
        return None;
    }
    let cases = latest_completed_review?;
    let mut count = 0_usize;
    let mut max_severity: Option<Severity> = None;
    let mut case_ids = Vec::<String>::new();
    for case in cases {
        if case.subject.kind != kind || case.subject.id != subject_id {
            continue;
        }
        count = count.saturating_add(case.findings.len());
        max_severity =
            Some(max_severity.map_or(case.severity, |current| current.max(case.severity)));
        if let Some(case_id) = case
            .findings
            .first()
            .map(|finding| finding.stable_key().as_str().to_string())
        {
            case_ids.push(case_id);
        }
    }
    if count == 0 {
        return None;
    }
    Some(ItemFindingsSummary {
        count,
        max_severity: max_severity?,
        first_case_id: case_ids.first().cloned()?,
        case_ids,
    })
}

pub fn findings_for_item(
    latest_completed_review: Option<&[FindingCase]>,
    assistant_enabled: bool,
    item_key: &str,
) -> Option<ItemFindingsSummary> {
    findings_for_subject(
        latest_completed_review,
        assistant_enabled,
        SubjectKind::App,
        item_key,
    )
}

fn findings_index_for_kind(
    cases: &[FindingCase],
    kind: SubjectKind,
) -> BTreeMap<String, ItemFindingsSummary> {
    let subject_ids = cases
        .iter()
        .filter(|case| case.subject.kind == kind)
        .map(|case| case.subject.id.clone())
        .collect::<BTreeSet<_>>();
    subject_ids
        .into_iter()
        .filter_map(|subject_id| {
            findings_for_subject(Some(cases), true, kind, &subject_id)
                .map(|summary| (subject_id, summary))
        })
        .collect()
}

pub(crate) fn item_findings_index(cases: &[FindingCase]) -> BTreeMap<String, ItemFindingsSummary> {
    findings_index_for_kind(cases, SubjectKind::App)
}

fn fact_text<'a>(finding: &'a Finding, key: &str) -> Option<&'a str> {
    let key = FactKey::new(key).ok()?;
    match finding.facts.get(&key) {
        Some(FactValue::Text(value)) => {
            let value = value.trim();
            (!value.is_empty()).then_some(value)
        }
        _ => None,
    }
}

fn device_targets_for_finding(finding: &Finding) -> BTreeSet<&str> {
    let targets = ["device_id", "other_device_id"]
        .into_iter()
        .filter_map(|key| fact_text(finding, key))
        .collect::<BTreeSet<_>>();
    if !targets.is_empty() {
        return targets;
    }
    BTreeSet::from([finding.subject.id.as_str()])
}

pub(crate) fn device_findings_index(
    cases: &[FindingCase],
) -> BTreeMap<String, ItemFindingsSummary> {
    let mut index = BTreeMap::<String, ItemFindingsSummary>::new();
    for case in cases
        .iter()
        .filter(|case| case.subject.kind == SubjectKind::Device)
    {
        let case_id = case
            .findings
            .first()
            .map(|finding| finding.stable_key().as_str().to_string());
        for finding in &case.findings {
            for device_id in device_targets_for_finding(finding) {
                let summary =
                    index
                        .entry(device_id.to_string())
                        .or_insert_with(|| ItemFindingsSummary {
                            count: 0,
                            max_severity: Severity::Low,
                            first_case_id: String::new(),
                            case_ids: Vec::new(),
                        });
                summary.count = summary.count.saturating_add(1);
                summary.max_severity = summary.max_severity.max(finding.severity);
                if let Some(case_id) = &case_id {
                    if summary.first_case_id.is_empty() {
                        summary.first_case_id = case_id.clone();
                    }
                    if !summary.case_ids.iter().any(|existing| existing == case_id) {
                        summary.case_ids.push(case_id.clone());
                    }
                }
            }
        }
    }
    index
}

pub fn prune_removed_cases_from_findings_indexes(
    item_findings: &mut BTreeMap<String, ItemFindingsSummary>,
    device_findings: &mut BTreeMap<String, ItemFindingsSummary>,
    removed_case_ids: &BTreeSet<String>,
) {
    if removed_case_ids.is_empty() {
        return;
    }
    item_findings.retain(|_, summary| !removed_case_ids.contains(&summary.first_case_id));
    device_findings.retain(|_, summary| !removed_case_ids.contains(&summary.first_case_id));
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
#[path = "../../../../tests/unit/snm-app/assistant/review.rs"]
mod tests;
