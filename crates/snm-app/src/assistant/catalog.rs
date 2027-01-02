use super::facts::{FactKey, FactMap, FactSnapshot, FactValue, UnixMillis};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::host_match::host_matches_exact_or_dot_boundary;
use super::playbooks::playbook_reference_for_finding;
use super::review::ordered_findings;
use crate::catalog_install::{
    current_catalog_os, parent_folder_for_os, path_is_lexically_concrete_for_os,
    path_within_install_folder,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogEvaluation {
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CatalogEvalContext<'a> {
    pub prior_first_seen: Option<&'a BTreeMap<StableKey, UnixMillis>>,
}

pub fn evaluate_catalog(
    snapshot: &FactSnapshot,
    context: CatalogEvalContext<'_>,
) -> CatalogEvaluation {
    let mut findings = Vec::new();
    for item in collected_catalog_items(snapshot) {
        evaluate_expected_destination(&item, snapshot.collected_at, &mut findings);
        evaluate_install_folder(&item, snapshot.collected_at, &mut findings);
        evaluate_dual_use(&item, snapshot.collected_at, &mut findings);
        evaluate_remote_access(&item, snapshot.collected_at, &mut findings);
    }

    let mut unique = BTreeMap::new();
    for mut finding in findings {
        let stable_key = finding.stable_key();
        if let Some(prior) = context
            .prior_first_seen
            .and_then(|prior| prior.get(&stable_key))
        {
            finding.first_seen = *prior;
        }
        unique.entry(stable_key).or_insert(finding);
    }
    CatalogEvaluation {
        findings: ordered_findings(unique.into_values()),
    }
}

pub(crate) fn key(name: &str) -> Option<FactKey> {
    FactKey::new(name).ok()
}

pub(crate) fn put_fact(facts: &mut FactMap, name: &str, value: FactValue) {
    if let Some(key) = key(name) {
        facts.insert(key, value);
    }
}

fn make_finding(
    kind: &str,
    severity: Severity,
    item: &CollectedCatalogItem,
    mut facts: FactMap,
    observed_at: UnixMillis,
) -> Option<Finding> {
    let kind = FindingKind::new(kind).ok()?;
    let subject = Subject::new(SubjectKind::App, item.item_key.clone()).ok()?;
    let playbook = playbook_reference_for_finding(&kind)?;
    put_fact(&mut facts, "item", FactValue::Text(item.display.clone()));
    put_fact(
        &mut facts,
        "item_key",
        FactValue::Text(item.item_key.clone()),
    );
    put_fact(&mut facts, "app", FactValue::Text(item.app.clone()));
    put_fact(
        &mut facts,
        "entry",
        FactValue::Text(item.catalog_entry_name.clone()),
    );
    put_fact(
        &mut facts,
        "destination",
        FactValue::Text(item.destination.clone()),
    );
    put_fact(
        &mut facts,
        "host_key",
        FactValue::Text(item.host_key.clone()),
    );
    put_fact(&mut facts, "exe", FactValue::Text(item.exe.clone()));
    put_fact(&mut facts, "decision", FactValue::Integer(item.decision));
    put_fact(
        &mut facts,
        "catalog_category",
        FactValue::Text(item.catalog_category.clone()),
    );
    put_fact(
        &mut facts,
        "catalog_protected_path",
        FactValue::Boolean(item.catalog_protected_path),
    );
    put_fact(
        &mut facts,
        "catalog_file_name_match",
        FactValue::Boolean(item.catalog_file_name_match),
    );
    put_fact(
        &mut facts,
        "catalog_dual_use",
        FactValue::Boolean(item.catalog_dual_use),
    );
    put_fact(
        &mut facts,
        "catalog_install_folders",
        FactValue::TextList(item.catalog_install_folders.clone()),
    );
    put_fact(
        &mut facts,
        "catalog_location_hint_count",
        FactValue::Integer(item.catalog_location_hint_count),
    );
    put_fact(
        &mut facts,
        "catalog_unresolved_location_hint_count",
        FactValue::Integer(item.catalog_unresolved_location_hint_count),
    );
    put_fact(
        &mut facts,
        "active_now",
        FactValue::Boolean(item.active_now),
    );
    put_fact(
        &mut facts,
        "active_leaves_computer",
        FactValue::Boolean(item.active_leaves_computer),
    );
    put_fact(
        &mut facts,
        "active_outbound_initiation_observed",
        FactValue::Boolean(item.active_outbound_initiation_observed),
    );
    put_fact(&mut facts, "is_local", FactValue::Boolean(item.is_local));
    Some(Finding::new(
        kind,
        severity,
        subject,
        facts,
        observed_at,
        playbook,
    ))
}

fn evaluate_expected_destination(
    item: &CollectedCatalogItem,
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if item.decision == 0 || item.catalog_entry_name.trim().is_empty() {
        return;
    }
    let expected = item
        .catalog_expected_domain_suffixes
        .iter()
        .filter(|suffix| !suffix.trim().is_empty())
        .count();
    if expected == 0
        || item
            .catalog_expected_domain_suffixes
            .iter()
            .any(|suffix| host_matches_exact_or_dot_boundary(&item.host_key, suffix))
        || item.catalog_linked_service_domain_matches_destination
    {
        return;
    }
    let security = item.catalog_category.eq_ignore_ascii_case("security");
    let (kind, severity) = if security {
        ("PB-C06", Severity::Medium)
    } else {
        ("PB-C01", Severity::Low)
    };
    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "expected_domain_count",
        FactValue::Integer(expected.min(i64::MAX as usize) as i64),
    );
    if let Some(finding) = make_finding(kind, severity, item, facts, observed_at) {
        findings.push(finding);
    }
}

fn evaluate_install_folder(
    item: &CollectedCatalogItem,
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if item.decision == 0
        || item.catalog_entry_name.trim().is_empty()
        || item.catalog_protected_path
        || !item.catalog_file_name_match
        || item.catalog_location_hint_count == 0
        || item.catalog_unresolved_location_hint_count > 0
    {
        return;
    }
    let os = current_catalog_os();
    if !path_is_lexically_concrete_for_os(&item.exe, os) {
        return;
    }
    let Some(folder) = parent_folder_for_os(&item.exe, os) else {
        return;
    };
    if item
        .catalog_install_folders
        .iter()
        .any(|install_folder| path_within_install_folder(&item.exe, install_folder, os))
    {
        return;
    }
    let mut facts = FactMap::new();
    put_fact(&mut facts, "folder", FactValue::Text(folder));
    if let Some(finding) = make_finding("PB-C03", Severity::Medium, item, facts, observed_at) {
        findings.push(finding);
    }
}

fn evaluate_dual_use(
    item: &CollectedCatalogItem,
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if item.decision == 0
        || item.catalog_entry_name.trim().is_empty()
        || !item.catalog_dual_use
        || !item.active_now
        || !item.active_leaves_computer
        || !item.active_outbound_initiation_observed
    {
        return;
    }
    if let Some(finding) = make_finding("PB-C04", Severity::Low, item, FactMap::new(), observed_at)
    {
        findings.push(finding);
    }
}

fn evaluate_remote_access(
    item: &CollectedCatalogItem,
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if item.decision == 0
        || item.catalog_entry_name.trim().is_empty()
        || !item.catalog_category.eq_ignore_ascii_case("remote-access")
        || !item.active_now
        || !item.active_leaves_computer
    {
        return;
    }
    if let Some(finding) = make_finding("PB-C05", Severity::Low, item, FactMap::new(), observed_at)
    {
        findings.push(finding);
    }
}

pub(crate) type ScopedFields<'a> = BTreeMap<&'a str, &'a FactValue>;

pub(crate) fn scoped_rows<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
) -> BTreeMap<&'a str, ScopedFields<'a>> {
    let prefix = format!("{collection}.");
    let mut rows = BTreeMap::new();
    for fact in &snapshot.facts {
        let key = fact.key.as_str();
        let Some(rest) = key.strip_prefix(&prefix) else {
            continue;
        };
        if rest.len() <= 33
            || !rest.as_bytes()[..32]
                .iter()
                .all(|byte| byte.is_ascii_hexdigit())
            || rest.as_bytes()[32] != b'.'
        {
            continue;
        }
        let scope = &rest[..32];
        let field = &rest[33..];
        if field.is_empty() {
            continue;
        }
        rows.entry(scope)
            .or_insert_with(BTreeMap::new)
            .insert(field, &fact.value);
    }
    rows
}

pub(crate) fn text_field<'a>(fields: &ScopedFields<'a>, name: &str) -> Option<&'a str> {
    match fields.get(name) {
        Some(FactValue::Text(value)) => Some(value.as_str()),
        _ => None,
    }
}

pub(crate) fn bool_field(fields: &ScopedFields<'_>, name: &str) -> Option<bool> {
    match fields.get(name) {
        Some(FactValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}

pub(crate) fn integer_field(fields: &ScopedFields<'_>, name: &str) -> Option<i64> {
    match fields.get(name) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        _ => None,
    }
}

pub(crate) fn text_list_field(fields: &ScopedFields<'_>, name: &str) -> Vec<String> {
    match fields.get(name) {
        Some(FactValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

#[derive(Clone, Debug)]
struct CollectedCatalogItem {
    item_key: String,
    host_key: String,
    app: String,
    destination: String,
    display: String,
    exe: String,
    decision: i64,
    catalog_category: String,
    catalog_entry_name: String,
    catalog_expected_domain_suffixes: Vec<String>,
    catalog_linked_service_domain_matches_destination: bool,
    catalog_protected_path: bool,
    catalog_file_name_match: bool,
    catalog_dual_use: bool,
    catalog_install_folders: Vec<String>,
    catalog_location_hint_count: i64,
    catalog_unresolved_location_hint_count: i64,
    active_now: bool,
    active_leaves_computer: bool,
    active_outbound_initiation_observed: bool,
    is_local: bool,
}

fn collected_catalog_items(snapshot: &FactSnapshot) -> Vec<CollectedCatalogItem> {
    let mut items = scoped_rows(snapshot, "scorecard_item")
        .into_values()
        .filter_map(|fields| {
            let item_key = text_field(&fields, "item_key")?.to_string();
            if item_key.is_empty() {
                return None;
            }
            let app = text_field(&fields, "app_display").unwrap_or_default();
            let destination = text_field(&fields, "destination_display").unwrap_or_default();
            let display = match (app.is_empty(), destination.is_empty()) {
                (false, false) => format!("{app} to {destination}"),
                (false, true) => app.to_string(),
                (true, false) => destination.to_string(),
                (true, true) => item_key.clone(),
            };
            Some(CollectedCatalogItem {
                item_key,
                host_key: text_field(&fields, "host_key")
                    .unwrap_or_default()
                    .to_string(),
                app: app.to_string(),
                destination: destination.to_string(),
                display,
                exe: text_field(&fields, "exe").unwrap_or_default().to_string(),
                decision: integer_field(&fields, "decision").unwrap_or(-1),
                catalog_category: text_field(&fields, "catalog_category")
                    .unwrap_or_default()
                    .to_string(),
                catalog_entry_name: text_field(&fields, "catalog_entry_name")
                    .unwrap_or_default()
                    .to_string(),
                catalog_expected_domain_suffixes: text_list_field(
                    &fields,
                    "catalog_expected_domain_suffixes",
                ),
                catalog_linked_service_domain_matches_destination: bool_field(
                    &fields,
                    "catalog_linked_service_domain_matches_destination",
                )
                .unwrap_or(false),
                catalog_protected_path: bool_field(&fields, "catalog_protected_path")
                    .unwrap_or(false),
                catalog_file_name_match: bool_field(&fields, "catalog_file_name_match")
                    .unwrap_or(false),
                catalog_dual_use: bool_field(&fields, "catalog_dual_use").unwrap_or(false),
                catalog_install_folders: text_list_field(&fields, "catalog_install_folders"),
                catalog_location_hint_count: integer_field(&fields, "catalog_location_hint_count")
                    .unwrap_or(0),
                catalog_unresolved_location_hint_count: integer_field(
                    &fields,
                    "catalog_unresolved_location_hint_count",
                )
                .unwrap_or(0),
                active_now: bool_field(&fields, "active_now").unwrap_or(false),
                active_leaves_computer: bool_field(&fields, "active_leaves_computer")
                    .unwrap_or(false),
                active_outbound_initiation_observed: bool_field(
                    &fields,
                    "active_outbound_initiation_observed",
                )
                .unwrap_or(false),
                is_local: bool_field(&fields, "is_local").unwrap_or(false),
            })
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    items
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/catalog.rs"]
mod tests;
