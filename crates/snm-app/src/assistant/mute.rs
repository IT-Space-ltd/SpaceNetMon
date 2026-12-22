use super::facts::{FactMap, FactValue};
use super::findings::{Finding, SubjectKind};
use std::collections::BTreeSet;

pub const MAX_APP_MUTE_KEY_BYTES: usize = 253;

/// Canonical application identity used by Assistant app mutes. This follows
/// the Scorecard's basename-oriented application key rather than inventing a
/// stronger identity: path separators are removed, case is normalized, a
/// trailing Windows `.exe` suffix is ignored, and the result is byte-bounded.
/// It is deliberately not a code-signing or malware-proof identity.
pub fn canonical_app_mute_key(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return String::new();
    }
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    truncate_bytes(
        &crate::identify::normalize_exe_name(basename),
        MAX_APP_MUTE_KEY_BYTES,
    )
}

fn truncate_bytes(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn fact_text<'a>(facts: &'a FactMap, key: &str) -> Option<&'a str> {
    facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() != key {
            return None;
        }
        match value {
            FactValue::Text(text) if !text.trim().is_empty() => Some(text.as_str()),
            _ => None,
        }
    })
}

fn item_key_app_part(item_key: &str) -> Option<String> {
    let app_part = item_key
        .split_once('|')
        .map(|(app_key, _)| app_key)
        .unwrap_or(item_key);
    let key = canonical_app_mute_key(app_part);
    (!key.is_empty() && !generic_app_placeholder(&key)).then_some(key)
}

fn generic_app_placeholder(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "-" | "any application" | "unknown" | "unknown application"
    )
}

fn insert_candidate(keys: &mut BTreeSet<String>, value: Option<&str>) {
    let Some(value) = value else {
        return;
    };
    if generic_app_placeholder(value) {
        return;
    }
    let key = canonical_app_mute_key(value);
    if !key.is_empty() {
        keys.insert(key);
    }
}

fn insert_item_candidate(keys: &mut BTreeSet<String>, value: Option<&str>) {
    let Some(value) = value else {
        return;
    };
    if let Some(key) = item_key_app_part(value)
        && !generic_app_placeholder(&key)
    {
        keys.insert(key);
    }
}

/// All exact application-key candidates evidenced by one finding. The first
/// two forms are Scorecard item identity (`app_key|host_key`). Path and app
/// facts contribute only their normalized basename. There is no substring,
/// wildcard, destination, or host matching: a stored mute suppresses a finding
/// only when one of these exact candidates is the stored key.
pub fn finding_app_key_candidates(finding: &Finding) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if finding.subject.kind == SubjectKind::App {
        insert_item_candidate(&mut keys, Some(&finding.subject.id));
    }
    insert_item_candidate(&mut keys, fact_text(&finding.facts, "item_key"));
    insert_candidate(&mut keys, fact_text(&finding.facts, "app_key"));
    for key in ["exe", "program", "app", "program_script"] {
        insert_candidate(&mut keys, fact_text(&finding.facts, key));
    }
    keys
}

/// Deterministic identity evidenced by finding facts without using the
/// finding subject. Scorecard item identity is strongest; executable/program
/// facts are used for rule findings, with generic placeholders such as "any
/// application" ignored.
pub fn primary_app_mute_key_from_facts(facts: &FactMap) -> Option<String> {
    if let Some(key) = fact_text(facts, "item_key").and_then(item_key_app_part) {
        return Some(key);
    }
    for key in ["app_key", "exe", "program", "app", "program_script"] {
        let Some(value) = fact_text(facts, key) else {
            continue;
        };
        if generic_app_placeholder(value) {
            continue;
        }
        let candidate = canonical_app_mute_key(value);
        if !candidate.is_empty() {
            return Some(candidate);
        }
    }
    None
}

/// Deterministic identity stored when the user chooses Mute for this app.
/// An application subject wins over fact fallbacks because it is the direct
/// Scorecard-style item identity.
pub fn primary_app_mute_key(finding: &Finding) -> Option<String> {
    if finding.subject.kind == SubjectKind::App
        && let Some(key) = item_key_app_part(&finding.subject.id)
    {
        return Some(key);
    }
    primary_app_mute_key_from_facts(&finding.facts)
}

pub fn primary_app_mute_key_for_findings(findings: &[Finding]) -> Option<String> {
    findings.iter().find_map(primary_app_mute_key)
}

pub fn finding_matches_muted_app(finding: &Finding, muted_app_keys: &BTreeSet<String>) -> bool {
    !muted_app_keys.is_empty()
        && finding_app_key_candidates(finding)
            .iter()
            .any(|key| muted_app_keys.contains(key))
}

#[cfg(test)]
mod tests {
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
}
