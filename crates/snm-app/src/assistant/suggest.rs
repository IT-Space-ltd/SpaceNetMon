use super::facts::{FactKey, FactMap, FactValue, sanitize_fact_text};
use super::findings::{Finding, SubjectKind};
use super::playbooks::{
    RenderedPlaybookCard, SUGGESTED_OPTION_KEEP_WATCHING, SUGGESTED_OPTION_MUTE_APP,
};

pub const MAX_SUGGESTED_NEXT_STEPS: usize = 3;
pub const CHECK_DETAILS_FIRST_TEXT: &str = "Check the app's details first";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistantSuggestionAction {
    Adjust(usize),
    KeepWatching,
    MuteApp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantSuggestionView {
    pub id: String,
    pub label: String,
    pub consequence_label: String,
    pub consequence: String,
    /// Escaped glossary-decorated markdown companion of `consequence` with
    /// identical visible text; see [`super::playbooks::RenderedCardStyledText`].
    pub consequence_styled: String,
    pub action: AssistantSuggestionAction,
    /// True only when deterministic app identity exists for the merged case.
    /// The click handler must use this typed bit rather than comparing the
    /// user-visible label string.
    pub app_wide: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssistantSuggestionSet {
    pub options: Vec<AssistantSuggestionView>,
    pub check_details_first: bool,
    /// Display-ready sentence for the What we saw section. It is deliberately
    /// outside confidence calculation: the prior decision is user context, not
    /// independent evidence breadth.
    pub prior_decision_line: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionAdjustInput {
    pub card_index: usize,
    pub adjust_index: usize,
    pub actions: Vec<String>,
    pub program_rule_scoped: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuggestionItemContext {
    pub item_key: String,
    pub app_key: String,
    pub exe: String,
    pub catalog_category: String,
    pub catalog_protected_path: bool,
    pub decision: i64,
}

pub fn enrich_finding_facts_with_suggestion_context(
    finding: &mut Finding,
    contexts: &[SuggestionItemContext],
) {
    if contexts.is_empty() {
        return;
    }
    let fact_item_key = fact_text(&finding.facts, "item_key").map(str::to_string);
    for context in contexts {
        let same_item = (finding.subject.kind == SubjectKind::App
            && finding.subject.id == context.item_key)
            || fact_item_key.as_deref() == Some(context.item_key.as_str());
        if same_item {
            insert_integer_fact_if_absent(&mut finding.facts, "decision", context.decision);
            insert_text_fact_if_absent_or_empty(&mut finding.facts, "exe", &context.exe);
            insert_text_fact_if_absent_or_empty(
                &mut finding.facts,
                "catalog_category",
                &context.catalog_category,
            );
            if context.catalog_protected_path {
                insert_bool_fact_if_absent(&mut finding.facts, "catalog_protected_path", true);
            }
        }
        if !context_matches_finding_app(finding, context) {
            continue;
        }
        insert_text_fact_if_absent_or_empty(
            &mut finding.facts,
            "catalog_category",
            &context.catalog_category,
        );
        if context.catalog_protected_path {
            insert_bool_fact_if_absent(&mut finding.facts, "catalog_protected_path", true);
        }
    }
}

fn insert_text_fact_if_absent_or_empty(facts: &mut FactMap, key: &str, value: &str) {
    let value = sanitize_fact_text(value);
    if value.is_empty() || fact_text(facts, key).is_some() {
        return;
    }
    if let Ok(fact_key) = FactKey::new(key) {
        facts.insert(fact_key, FactValue::Text(value));
    }
}

fn insert_integer_fact_if_absent(facts: &mut FactMap, key: &str, value: i64) {
    if fact_integer(facts, key).is_some() {
        return;
    }
    if let Ok(fact_key) = FactKey::new(key) {
        facts.insert(fact_key, FactValue::Integer(value));
    }
}

fn insert_bool_fact_if_absent(facts: &mut FactMap, key: &str, value: bool) {
    if fact_bool(facts, key).is_some() {
        return;
    }
    if let Ok(fact_key) = FactKey::new(key) {
        facts.insert(fact_key, FactValue::Boolean(value));
    }
}

fn context_matches_finding_app(finding: &Finding, context: &SuggestionItemContext) -> bool {
    if context.catalog_category.trim().is_empty() && !context.catalog_protected_path {
        return false;
    }
    if finding.subject.kind == SubjectKind::App
        && !context.app_key.is_empty()
        && finding
            .subject
            .id
            .split_once('|')
            .map(|(app_key, _)| app_key)
            .unwrap_or(finding.subject.id.as_str())
            == context.app_key.as_str()
    {
        return true;
    }
    let context_exe = (!context.exe.trim().is_empty())
        .then(|| snm_core::catalog_path::normalize_runtime_exe_path(&context.exe));
    for key in ["exe", "program", "program_script"] {
        let Some(path) = fact_text(&finding.facts, key) else {
            continue;
        };
        let normalized_path = snm_core::catalog_path::normalize_runtime_exe_path(path);
        if context_exe.as_deref() == Some(normalized_path.as_str()) {
            return true;
        }
    }
    !context.app_key.is_empty()
        && fact_text(&finding.facts, "app").is_some_and(|app| {
            crate::identify::normalize_exe_name(app).as_str() == context.app_key.as_str()
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    id: String,
    card_index: usize,
    adjust_index: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PriorDecision {
    LooksFine,
    Suspicious,
}

/// Build the deterministic, click-only suggested-next-step list for one merged
/// finding case.
///
/// Schema-v2 cards with a non-empty `suggest` list contribute that explicit
/// order. Legacy schema-v1 cards have no such field, so their fallback order is
/// the declared adjust-action order followed by keep-watching and mute. The
/// first occurrence of a duplicate id wins across merged cards. Reordering for
/// a prior decision happens before the three-option cap so the correlated
/// choice is not accidentally truncated; the protected-path/category safety
/// reorder is applied last and therefore wins any conflict. If a hard
/// prior-decision or protected-app rule needs Keep watching but an explicit
/// schema-v2 list omitted it, that reserved safe choice is reintroduced
/// rather than violating the hard ordering rule.
pub fn suggested_next_steps(
    cards: &[RenderedPlaybookCard],
    adjusts: &[SuggestionAdjustInput],
    subject_kind: SubjectKind,
    fact_maps: &[&FactMap],
) -> AssistantSuggestionSet {
    if cards.is_empty() {
        return AssistantSuggestionSet::default();
    }
    let mut candidates = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (card_index, card) in cards.iter().enumerate() {
        let ids = if card.suggest.is_empty() {
            let mut fallback = Vec::new();
            for input in adjusts
                .iter()
                .filter(|input| input.card_index == card_index)
            {
                fallback.extend(input.actions.iter().cloned());
            }
            fallback.push(SUGGESTED_OPTION_KEEP_WATCHING.to_string());
            fallback.push(SUGGESTED_OPTION_MUTE_APP.to_string());
            fallback
        } else {
            card.suggest.clone()
        };
        for id in ids {
            let adjust_index =
                if id == SUGGESTED_OPTION_KEEP_WATCHING || id == SUGGESTED_OPTION_MUTE_APP {
                    None
                } else {
                    adjusts.iter().find_map(|input| {
                        (input.card_index == card_index
                            && input.actions.iter().any(|action| action == &id))
                        .then_some(input.adjust_index)
                    })
                };
            if adjust_index.is_none()
                && id != SUGGESTED_OPTION_KEEP_WATCHING
                && id != SUGGESTED_OPTION_MUTE_APP
            {
                continue;
            }
            if !seen.insert(id.clone()) {
                continue;
            }
            candidates.push(Candidate {
                id,
                card_index,
                adjust_index,
            });
        }
    }

    let prior_decision = prior_decision(fact_maps);
    if let Some(decision) = prior_decision {
        match decision {
            PriorDecision::LooksFine => {
                ensure_keep_watching_candidate(&mut candidates);
                move_to_front(&mut candidates, |candidate| {
                    candidate.id == SUGGESTED_OPTION_KEEP_WATCHING
                });
            }
            PriorDecision::Suspicious => {
                move_to_front(&mut candidates, |candidate| {
                    is_restrictive_action(&candidate.id)
                });
            }
        }
    }

    let protected = protected_app_context(fact_maps);
    if protected {
        if !candidates
            .iter()
            .any(|candidate| !is_restrictive_action(&candidate.id))
        {
            ensure_keep_watching_candidate(&mut candidates);
        }
        move_to_front(&mut candidates, |candidate| {
            !is_restrictive_action(&candidate.id)
        });
    }
    candidates.truncate(MAX_SUGGESTED_NEXT_STEPS);

    let app_identity_available = subject_kind == SubjectKind::App
        || fact_maps
            .iter()
            .any(|facts| super::mute::primary_app_mute_key_from_facts(facts).is_some());
    let options = candidates
        .into_iter()
        .filter_map(|candidate| {
            let card = cards.get(candidate.card_index)?;
            let blocked_consequence = uses_blocked_consequence(&candidate.id);
            let (consequence_label, consequence, consequence_styled) = if blocked_consequence {
                (
                    card.consequence_labels.if_blocked.to_string(),
                    card.if_blocked.clone(),
                    card.styled.if_blocked.clone(),
                )
            } else {
                (
                    card.consequence_labels.if_allowed.to_string(),
                    card.if_allowed.clone(),
                    card.styled.if_allowed.clone(),
                )
            };
            let action = if candidate.id == SUGGESTED_OPTION_KEEP_WATCHING {
                AssistantSuggestionAction::KeepWatching
            } else if candidate.id == SUGGESTED_OPTION_MUTE_APP {
                AssistantSuggestionAction::MuteApp
            } else {
                AssistantSuggestionAction::Adjust(candidate.adjust_index?)
            };
            let app_wide = candidate.id == SUGGESTED_OPTION_MUTE_APP && app_identity_available;
            Some(AssistantSuggestionView {
                label: suggestion_label(
                    &candidate.id,
                    app_identity_available,
                    candidate.adjust_index.is_some_and(|adjust_index| {
                        adjusts.iter().any(|input| {
                            input.adjust_index == adjust_index && input.program_rule_scoped
                        })
                    }),
                ),
                consequence_label,
                consequence,
                consequence_styled,
                action,
                app_wide,
                id: candidate.id,
            })
        })
        .collect();

    AssistantSuggestionSet {
        options,
        check_details_first: protected,
        prior_decision_line: prior_decision.map(|decision| match decision {
            PriorDecision::LooksFine => {
                "Previous decision for this app and destination: Looks fine.".to_string()
            }
            PriorDecision::Suspicious => {
                "Previous decision for this app and destination: Suspicious.".to_string()
            }
        }),
    }
}

fn ensure_keep_watching_candidate(candidates: &mut Vec<Candidate>) {
    if candidates
        .iter()
        .any(|candidate| candidate.id == SUGGESTED_OPTION_KEEP_WATCHING)
    {
        return;
    }
    candidates.insert(
        0,
        Candidate {
            id: SUGGESTED_OPTION_KEEP_WATCHING.to_string(),
            card_index: 0,
            adjust_index: None,
        },
    );
}

fn move_to_front(candidates: &mut Vec<Candidate>, predicate: impl Fn(&Candidate) -> bool) {
    if let Some(position) = candidates.iter().position(predicate)
        && position != 0
    {
        let candidate = candidates.remove(position);
        candidates.insert(0, candidate);
    }
}

/// Actions whose normal purpose is to remove, disable, block, or restrict
/// something. This narrower set drives protected-app and prior-decision
/// ordering; consequence-line selection separately recognizes other
/// change-oriented adjust actions.
fn is_restrictive_action(id: &str) -> bool {
    matches!(
        id,
        "add_block_entry"
            | "create_block_rule"
            | "create_inbound_block_rule"
            | "delete"
            | "disable"
            | "restrict_device"
            | "update_or_disable"
    )
}

fn uses_blocked_consequence(id: &str) -> bool {
    if matches!(
        id,
        "edit_assistant_group" | "edit_sensitivity" | "mute_application"
    ) {
        return false;
    }
    is_restrictive_action(id)
        || matches!(
            id,
            "add_exclusion"
                | "assign_groups"
                | "choose_resolver"
                | "create_device_rule"
                | "open_certificate_status"
                | "open_rule_editor"
                | "open_service_status"
                | "recreate_ca"
                | "renew_ca"
                | "resume_filtering"
                | "review_or_allow"
                | "show_priority_controls"
                | "update_now"
        )
        || id.starts_with("edit_")
        || id.starts_with("enable_")
        || id.starts_with("focus_")
}

fn suggestion_label(id: &str, app_identity_available: bool, program_rule_scoped: bool) -> String {
    match id {
        SUGGESTED_OPTION_KEEP_WATCHING => "Keep watching".to_string(),
        SUGGESTED_OPTION_MUTE_APP => {
            if app_identity_available {
                "Mute for this app".to_string()
            } else {
                "Mute this item".to_string()
            }
        }
        "add_block_entry" => "Block domain".to_string(),
        "create_block_rule" => {
            if program_rule_scoped {
                "Block application".to_string()
            } else {
                humanize_action_id(id)
            }
        }
        "create_inbound_block_rule" => "Block inbound traffic".to_string(),
        "delete" => "Delete".to_string(),
        "disable" => "Disable".to_string(),
        "restrict_device" => "Restrict device".to_string(),
        "update_or_disable" => "Update or disable".to_string(),
        other => humanize_action_id(other),
    }
}

fn humanize_action_id(id: &str) -> String {
    let mut words = id.split('_').filter(|word| !word.is_empty());
    let Some(first) = words.next() else {
        return "Adjust".to_string();
    };
    let mut label = first[0..1].to_uppercase();
    label.push_str(&first[1..]);
    for word in words {
        label.push(' ');
        label.push_str(word);
    }
    label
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

fn fact_bool(facts: &FactMap, key: &str) -> Option<bool> {
    facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() != key {
            return None;
        }
        match value {
            FactValue::Boolean(flag) => Some(*flag),
            _ => None,
        }
    })
}

fn fact_integer(facts: &FactMap, key: &str) -> Option<i64> {
    facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() != key {
            return None;
        }
        match value {
            FactValue::Integer(number) => Some(*number),
            _ => None,
        }
    })
}

fn prior_decision(fact_maps: &[&FactMap]) -> Option<PriorDecision> {
    for facts in fact_maps {
        for key in ["decision", "scorecard_decision"] {
            match fact_integer(facts, key) {
                Some(0) => return Some(PriorDecision::LooksFine),
                Some(1) => return Some(PriorDecision::Suspicious),
                _ => {}
            }
        }
    }
    None
}

fn protected_app_context(fact_maps: &[&FactMap]) -> bool {
    fact_maps.iter().any(|facts| {
        fact_bool(facts, "catalog_protected_path") == Some(true)
            || fact_text(facts, "catalog_category").is_some_and(|category| {
                matches!(
                    category.trim().to_ascii_lowercase().as_str(),
                    "operating-system" | "security"
                )
            })
            || ["exe", "program", "program_script", "app"]
                .iter()
                .filter_map(|key| fact_text(facts, key))
                .any(is_protected_system_path)
    })
}

/// Conservative path-only protected-location check used for option ordering.
/// It recognizes the catalog's Windows System32/SysWOW64/direct-Windows rules
/// and the POSIX system locations shared by the macOS protected-path catalog
/// rule (`/System`, `/usr/libexec`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`).
/// The check is deterministic data normalization only; it does not inspect the
/// filesystem or claim code-signature verification.
pub fn is_protected_system_path(path: &str) -> bool {
    let normalized = snm_core::catalog_path::normalize_runtime_exe_path(path);
    let windowsish = normalized
        .strip_prefix("//?/")
        .or_else(|| normalized.strip_prefix("//./"))
        .unwrap_or(&normalized);
    if windowsish.len() >= 3
        && windowsish.as_bytes()[0].is_ascii_alphabetic()
        && windowsish.as_bytes()[1] == b':'
        && windowsish.as_bytes()[2] == b'/'
    {
        return snm_core::catalog_path::is_protected_windows_exe_path(windowsish);
    }
    snm_core::catalog_path::is_protected_macos_exe_path(&normalized)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/suggest.rs"]
mod tests;
