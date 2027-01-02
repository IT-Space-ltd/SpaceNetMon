use crate::assistant::findings::Severity;
use crate::assistant::review::ItemFindingsSummary;
use std::collections::BTreeMap;

pub const OPEN_IN_ASSISTANT_LABEL: &str = "Open in Assistant";
pub const ASSISTANT_CASE_UNAVAILABLE_STATUS: &str =
    "The linked Assistant case is not in the visible latest review.";
pub const ASSISTANT_LINK_HELP_LABEL: &str = "Assistant links";
pub const ASSISTANT_LINK_HELP: &str = "Assistant links are read-only. When the latest completed review has findings for an item, the row shows the finding count and highest severity; details can open the matching Assistant case when it is in the presented review cases. Links disappear when review is off or no matching finding exists.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantItemBadge {
    pub count_text: String,
    pub severity_text: String,
    pub severity_rank: i32,
    pub case_id: String,
}

pub fn findings_count_text(count: usize) -> String {
    format!("{count} findings")
}

pub fn badge_from_summary(summary: &ItemFindingsSummary) -> Option<AssistantItemBadge> {
    if summary.count == 0 || summary.first_case_id.is_empty() {
        return None;
    }
    let (severity_text, severity_rank) = match summary.max_severity {
        Severity::Low => ("Low", 0),
        Severity::Medium => ("Medium", 1),
        Severity::High => ("High", 2),
    };
    Some(AssistantItemBadge {
        count_text: findings_count_text(summary.count),
        severity_text: severity_text.to_string(),
        severity_rank,
        case_id: summary.first_case_id.clone(),
    })
}

pub fn badge_for_item(
    item_findings: Option<&BTreeMap<String, ItemFindingsSummary>>,
    assistant_enabled: bool,
    item_key: &str,
) -> Option<AssistantItemBadge> {
    if !assistant_enabled {
        return None;
    }
    badge_from_summary(item_findings?.get(item_key)?)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/assistant_links.rs"]
mod tests;
