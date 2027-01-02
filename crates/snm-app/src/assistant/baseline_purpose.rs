use super::baseline::AssistantBaselineHour;
use super::catalog::{
    bool_field, integer_field, put_fact, scoped_rows, text_field, text_list_field,
};
use super::facts::{FactMap, FactSnapshot, FactValue, UnixMillis};
use super::findings::{Finding, FindingKind, Severity, StableKey, Subject, SubjectKind};
use super::host_match::host_matches_exact_or_dot_boundary;
use super::playbooks::playbook_reference_for_finding;
use super::review::ordered_findings;
use super::thresholds::UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselinePurposeEvaluation {
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BaselinePurposeEvalContext<'a> {
    pub prior_first_seen: Option<&'a BTreeMap<StableKey, UnixMillis>>,
    /// Current learning switch. Baseline cards fail closed when it is off.
    pub learning_enabled: bool,
    /// Retained hourly rows preloaded in bounded batches by the caller. `None`
    /// means the batch could not be loaded and is not treated as an empty history.
    pub baseline_hours: Option<&'a HashMap<String, Vec<AssistantBaselineHour>>>,
}

pub fn evaluate_baseline_purpose(
    snapshot: &FactSnapshot,
    context: BaselinePurposeEvalContext<'_>,
) -> BaselinePurposeEvaluation {
    let mut findings = Vec::new();
    for item in collected_items(snapshot) {
        evaluate_unusual_hour(&item, snapshot.collected_at, context, &mut findings);
        evaluate_file_change(
            &item,
            snapshot.collected_at,
            context.learning_enabled,
            &mut findings,
        );
        evaluate_domain_purposes(&item, snapshot.collected_at, &mut findings);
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
    BaselinePurposeEvaluation {
        findings: ordered_findings(unique.into_values()),
    }
}

#[derive(Clone, Debug)]
struct CollectedItem {
    item_key: String,
    app_key: String,
    host_key: String,
    app: String,
    destination: String,
    display: String,
    exe: String,
    decision: i64,
    last_seen_unix_ms: i64,
    catalog_background_class: String,
    domain_purpose_tags: Vec<String>,
    baseline_ready: bool,
    baseline_file_change_item_key: String,
    baseline_file_change_detected: i64,
}

fn collected_items(snapshot: &FactSnapshot) -> Vec<CollectedItem> {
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
            Some(CollectedItem {
                item_key,
                app_key: text_field(&fields, "app_key")
                    .unwrap_or_default()
                    .to_string(),
                host_key: text_field(&fields, "host_key")
                    .unwrap_or_default()
                    .to_string(),
                app: app.to_string(),
                destination: destination.to_string(),
                display,
                exe: text_field(&fields, "exe").unwrap_or_default().to_string(),
                decision: integer_field(&fields, "decision").unwrap_or(-1),
                last_seen_unix_ms: integer_field(&fields, "last_seen").unwrap_or(0),
                catalog_background_class: text_field(&fields, "catalog_background_class")
                    .unwrap_or_default()
                    .to_string(),
                domain_purpose_tags: text_list_field(&fields, "catalog_domain_purpose_tags"),
                baseline_ready: bool_field(&fields, "baseline_ready").unwrap_or(false),
                baseline_file_change_item_key: text_field(&fields, "baseline_file_change_item_key")
                    .unwrap_or_default()
                    .to_string(),
                baseline_file_change_detected: integer_field(
                    &fields,
                    "baseline_file_change_detected",
                )
                .unwrap_or(0),
            })
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.item_key.cmp(&right.item_key));
    items
}

fn make_finding(
    kind: &str,
    severity: Severity,
    subject_id: String,
    item: &CollectedItem,
    mut facts: FactMap,
    observed_at: UnixMillis,
) -> Option<Finding> {
    let kind = FindingKind::new(kind).ok()?;
    let subject = Subject::new(SubjectKind::App, subject_id).ok()?;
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
    Some(Finding::new(
        kind,
        severity,
        subject,
        facts,
        observed_at,
        playbook,
    ))
}

fn evaluate_unusual_hour(
    item: &CollectedItem,
    observed_at: UnixMillis,
    context: BaselinePurposeEvalContext<'_>,
    findings: &mut Vec<Finding>,
) {
    if !context.learning_enabled
        || item.decision == 0
        || !item.baseline_ready
        || !item
            .catalog_background_class
            .eq_ignore_ascii_case("interactive")
        || item.app_key.is_empty()
        || item.last_seen_unix_ms <= 0
    {
        return;
    }
    let current_epoch_hour = observed_at.0.div_euclid(3_600_000);
    let traffic_epoch_hour = item.last_seen_unix_ms.div_euclid(3_600_000);
    if traffic_epoch_hour != current_epoch_hour {
        return;
    }
    let Some(hours_by_app) = context.baseline_hours else {
        return;
    };
    let hour_of_day = traffic_epoch_hour.rem_euclid(24);
    // The owner-approved card text says exactly 14 days, so this evidence
    // window is fixed rather than sensitivity-scaled. The numeric threshold
    // still lives only in thresholds.rs.
    let retained_hours = UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS.div_euclid(3_600_000);
    let oldest_retained_hour = traffic_epoch_hour.saturating_sub(retained_hours - 1);
    let has_prior_traffic_at_hour =
        hours_by_app
            .get(&item.app_key)
            .into_iter()
            .flatten()
            .any(|row| {
                row.hour >= oldest_retained_hour
                    && row.hour < traffic_epoch_hour
                    && row.hour.rem_euclid(24) == hour_of_day
                    && (row.conn_count > 0 || row.rx_bytes > 0 || row.tx_bytes > 0)
            });
    if has_prior_traffic_at_hour {
        return;
    }

    let mut facts = FactMap::new();
    put_fact(
        &mut facts,
        "hour",
        FactValue::Text(format!("{hour_of_day:02}:00 UTC")),
    );
    let subject_id = format!("{}|hour-{traffic_epoch_hour}", item.app_key);
    if let Some(finding) = make_finding(
        "PB-B03",
        Severity::Low,
        subject_id,
        item,
        facts,
        observed_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_file_change(
    item: &CollectedItem,
    observed_at: UnixMillis,
    learning_enabled: bool,
    findings: &mut Vec<Finding>,
) {
    if !learning_enabled
        || item.decision == 0
        || !item.baseline_ready
        || item.baseline_file_change_item_key != item.item_key
    {
        return;
    }
    let mut facts = FactMap::new();
    if item.baseline_file_change_detected > 0 {
        put_fact(
            &mut facts,
            "baseline_file_change_detected",
            FactValue::TimestampUnixMs(item.baseline_file_change_detected),
        );
    }
    if let Some(finding) = make_finding(
        "PB-B04",
        Severity::Low,
        item.item_key.clone(),
        item,
        facts,
        observed_at,
    ) {
        findings.push(finding);
    }
}

fn evaluate_domain_purposes(
    item: &CollectedItem,
    observed_at: UnixMillis,
    findings: &mut Vec<Finding>,
) {
    if item.decision == 0 {
        return;
    }
    for (kind, purposes) in [
        ("PB-U01", &["update"][..]),
        ("PB-U02", &["telemetry", "crash-report"][..]),
        ("PB-U03", &["time-sync", "ocsp-crl", "captive-portal"][..]),
    ] {
        let Some(purpose) = matching_purpose(item, purposes) else {
            continue;
        };
        let mut facts = FactMap::new();
        put_fact(&mut facts, "purpose", FactValue::Text(purpose.to_string()));
        if let Some(finding) = make_finding(
            kind,
            Severity::Low,
            item.item_key.clone(),
            item,
            facts,
            observed_at,
        ) {
            findings.push(finding);
        }
    }
}

fn matching_purpose<'a>(item: &CollectedItem, purposes: &[&'a str]) -> Option<&'a str> {
    item.domain_purpose_tags.iter().find_map(|entry| {
        let (purpose, suffix) = entry.split_once('@')?;
        if purposes.contains(&purpose) && host_matches_exact_or_dot_boundary(&item.host_key, suffix)
        {
            purposes
                .iter()
                .copied()
                .find(|candidate| *candidate == purpose)
        } else {
            None
        }
    })
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/baseline_purpose.rs"]
mod tests;
