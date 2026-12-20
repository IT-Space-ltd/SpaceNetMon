use super::facts::{FactKey, FactMap, FactValue};
use super::findings::{FindingKind, Severity};
use super::{AssistantTypeError, validate_card_id, validate_lower_key};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter, Write as _};
use std::sync::OnceLock;

pub const PLAYBOOK_SCHEMA_VERSION: u32 = 1;
pub const MAX_CARD_TEXT_WORDS: usize = 80;
pub const STARTING_PLAYBOOK_COUNT: usize = 44;

pub const STARTING_PLAYBOOK_IDS: &[&str] = &[
    "PB-R01", "PB-R02", "PB-R03", "PB-R04", "PB-R05", "PB-R06", "PB-R07", "PB-R08", "PB-R09",
    "PB-R10", "PB-R11", "PB-R12", "PB-R13", "PB-R14", "PB-R15", "PB-R16", "PB-T01", "PB-T02",
    "PB-T03", "PB-T04", "PB-T05", "PB-T06", "PB-T07", "PB-T08", "PB-T09", "PB-T10", "PB-T11",
    "PB-T12", "PB-D01", "PB-D02", "PB-D03", "PB-D04", "PB-D05", "PB-D06", "PB-D07", "PB-D08",
    "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-N05", "PB-L01", "PB-L02", "PB-L03",
];

pub const EMBEDDED_PLAYBOOK_COUNT: usize = 150;

pub const EMBEDDED_PLAYBOOK_IDS: &[&str] = &[
    "PB-R01", "PB-R02", "PB-R03", "PB-R04", "PB-R05", "PB-R06", "PB-R07", "PB-R08", "PB-R09",
    "PB-R10", "PB-R11", "PB-R12", "PB-R13", "PB-R14", "PB-R15", "PB-R16", "PB-T01", "PB-T02",
    "PB-T03", "PB-T04", "PB-T05", "PB-T06", "PB-T07", "PB-T08", "PB-T09", "PB-T10", "PB-T11",
    "PB-T12", "PB-D01", "PB-D02", "PB-D03", "PB-D04", "PB-D05", "PB-D06", "PB-D07", "PB-D08",
    "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-N05", "PB-L01", "PB-L02", "PB-L03", "PB-R17",
    "PB-R18", "PB-R19", "PB-R20", "PB-R21", "PB-R22", "PB-R23", "PB-R24", "PB-R25", "PB-R26",
    "PB-R27", "PB-R28", "PB-R29", "PB-R30", "PB-R31", "PB-R32", "PB-R33", "PB-R34", "PB-R35",
    "PB-R36", "PB-R37", "PB-R38", "PB-R39", "PB-R40", "PB-R41", "PB-R42", "PB-R43", "PB-R44",
    "PB-R45", "PB-R46", "PB-R47", "PB-R48", "PB-R49", "PB-R50", "PB-T13", "PB-T14", "PB-T15",
    "PB-T16", "PB-T17", "PB-T18", "PB-T19", "PB-T20", "PB-T21", "PB-T22", "PB-T23", "PB-T24",
    "PB-T25", "PB-T26", "PB-T27", "PB-T28", "PB-T29", "PB-T30", "PB-T31", "PB-T32", "PB-D09",
    "PB-D10", "PB-D11", "PB-D12", "PB-D13", "PB-D14", "PB-D15", "PB-D16", "PB-D17", "PB-D18",
    "PB-D19", "PB-D20", "PB-D21", "PB-D22", "PB-D23", "PB-D24", "PB-D25", "PB-D26", "PB-D27",
    "PB-D28", "PB-D29", "PB-D30", "PB-N06", "PB-N07", "PB-N08", "PB-N09", "PB-N10", "PB-N11",
    "PB-N12", "PB-N13", "PB-N14", "PB-N15", "PB-N16", "PB-N17", "PB-N18", "PB-N19", "PB-N20",
    "PB-N21", "PB-N22", "PB-N23", "PB-N24", "PB-N25", "PB-L04", "PB-L05", "PB-L06", "PB-L07",
    "PB-L08", "PB-L09", "PB-L10", "PB-L11", "PB-L12", "PB-L13",
];

pub const KNOWN_ADJUST_TARGETS: &[&str] = &[
    "adblock_allow_list",
    "adblock_custom_block_list",
    "adblock_list_settings",
    "app_details",
    "dns_bypass_settings",
    "encrypted_dns_settings",
    "firewall_control_settings",
    "firewall_default_policy_settings",
    "firewall_rule_editor",
    "firewall_rule_group_assignment",
    "firewall_rule_list_expired",
    "firewall_service_status_settings",
    "forwarded_device_rule_editor",
    "network_device_details",
    "network_graph_highlight_devices",
    "resolver_settings",
    "scorecard_details",
    "tls_inspection_exclusions",
    "tls_inspection_settings",
];

const EMBEDDED_CARDS_JSON: &str = include_str!("cards.json");

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlaybookReference(String);

impl PlaybookReference {
    pub fn new(value: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let value = value.into();
        validate_card_id(&value, "playbook reference", 64)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for PlaybookReference {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaybookGroup {
    RulesPolicy,
    Threats,
    DnsAdblock,
    Network,
    TlsInspection,
}

impl PlaybookGroup {
    pub fn from_card_id(id: &str) -> Option<Self> {
        if id.starts_with("PB-R") {
            Some(Self::RulesPolicy)
        } else if id.starts_with("PB-T") {
            Some(Self::Threats)
        } else if id.starts_with("PB-D") {
            Some(Self::DnsAdblock)
        } else if id.starts_with("PB-N") {
            Some(Self::Network)
        } else if id.starts_with("PB-L") {
            Some(Self::TlsInspection)
        } else {
            None
        }
    }

    pub fn consequence_labels(self) -> ConsequenceLabels {
        match self {
            Self::RulesPolicy => ConsequenceLabels {
                if_allowed: "If you keep it as it is",
                if_blocked: "If you change or remove it",
                if_ignored: "If you ignore this",
            },
            Self::Threats => ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
                if_ignored: "If you ignore this",
            },
            Self::DnsAdblock => ConsequenceLabels {
                if_allowed: "If you leave it as it is",
                if_blocked: "If you change it",
                if_ignored: "If you ignore this",
            },
            Self::Network => ConsequenceLabels {
                if_allowed: "If you trust it",
                if_blocked: "If you restrict it",
                if_ignored: "If you ignore this",
            },
            Self::TlsInspection => ConsequenceLabels {
                if_allowed: "If you keep it on",
                if_blocked: "If you change it",
                if_ignored: "If you ignore this",
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ConsequenceLabels {
    pub if_allowed: &'static str,
    pub if_blocked: &'static str,
    pub if_ignored: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookAdjust {
    pub target: String,
    #[serde(default)]
    pub prefill_keys: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub instruction: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookCard {
    pub id: String,
    pub title: String,
    pub severity_hint: Severity,
    pub vars: Vec<String>,
    pub fires_when: String,
    pub not_when: String,
    pub meaning: String,
    pub why: String,
    pub if_allowed: String,
    pub if_blocked: String,
    pub if_ignored: String,
    pub steps: Vec<String>,
    pub adjust: Vec<PlaybookAdjust>,
}

impl PlaybookCard {
    pub fn group(&self) -> Option<PlaybookGroup> {
        PlaybookGroup::from_card_id(&self.id)
    }

    pub fn consequence_labels(&self) -> Option<ConsequenceLabels> {
        self.group().map(PlaybookGroup::consequence_labels)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookSet {
    cards: Vec<PlaybookCard>,
    by_id: BTreeMap<String, usize>,
}

impl PlaybookSet {
    fn new(cards: Vec<PlaybookCard>) -> Self {
        let by_id = cards
            .iter()
            .enumerate()
            .map(|(index, card)| (card.id.clone(), index))
            .collect();
        Self { cards, by_id }
    }

    pub fn len(&self) -> usize {
        self.cards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cards.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, PlaybookCard> {
        self.cards.iter()
    }

    pub fn get(&self, id: &str) -> Option<&PlaybookCard> {
        self.by_id.get(id).map(|index| &self.cards[*index])
    }

    pub fn missing_finding_cards<'a>(
        &self,
        kinds: impl IntoIterator<Item = &'a FindingKind>,
    ) -> Vec<String> {
        kinds
            .into_iter()
            .filter(|kind| self.get(kind.as_str()).is_none())
            .map(|kind| kind.as_str().to_owned())
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookValidationIssue {
    pub card_index: Option<usize>,
    pub card_id: Option<String>,
    pub message: String,
}

impl PlaybookValidationIssue {
    fn document(message: impl Into<String>) -> Self {
        Self {
            card_index: None,
            card_id: None,
            message: message.into(),
        }
    }

    fn card(index: usize, id: Option<String>, message: impl Into<String>) -> Self {
        Self {
            card_index: Some(index),
            card_id: id,
            message: message.into(),
        }
    }
}

impl Display for PlaybookValidationIssue {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match (self.card_index, self.card_id.as_deref()) {
            (Some(index), Some(id)) => write!(formatter, "card {index} ({id}): {}", self.message),
            (Some(index), None) => write!(formatter, "card {index}: {}", self.message),
            (None, _) => write!(formatter, "document: {}", self.message),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookLoadError {
    pub issues: Vec<PlaybookValidationIssue>,
}

impl PlaybookLoadError {
    fn parse(message: impl Into<String>) -> Self {
        Self {
            issues: vec![PlaybookValidationIssue::document(message)],
        }
    }
}

impl Display for PlaybookLoadError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(
            formatter,
            "playbook validation failed with {} issue(s)",
            self.issues.len()
        )?;
        for issue in &self.issues {
            writeln!(formatter, "- {issue}")?;
        }
        Ok(())
    }
}

impl Error for PlaybookLoadError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlaybookDocument {
    schema_version: Option<u32>,
    cards: Option<Vec<RawPlaybookCard>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPlaybookCard {
    id: Option<String>,
    title: Option<String>,
    severity_hint: Option<String>,
    vars: Option<Vec<String>>,
    fires_when: Option<String>,
    not_when: Option<String>,
    meaning: Option<String>,
    why: Option<String>,
    if_allowed: Option<String>,
    if_blocked: Option<String>,
    if_ignored: Option<String>,
    steps: Option<Vec<String>>,
    adjust: Option<Vec<RawPlaybookAdjust>>,
}

impl Default for RawPlaybookCard {
    fn default() -> Self {
        Self {
            id: None,
            title: None,
            severity_hint: None,
            vars: None,
            fires_when: None,
            not_when: None,
            meaning: None,
            why: None,
            if_allowed: None,
            if_blocked: None,
            if_ignored: None,
            steps: None,
            adjust: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPlaybookAdjust {
    target: Option<String>,
    prefill_keys: Option<Vec<String>>,
    actions: Option<Vec<String>>,
    instruction: Option<String>,
}

impl Default for RawPlaybookAdjust {
    fn default() -> Self {
        Self {
            target: None,
            prefill_keys: None,
            actions: None,
            instruction: None,
        }
    }
}

pub fn load_playbook_cards_json(input: &str) -> Result<PlaybookSet, PlaybookLoadError> {
    let document: RawPlaybookDocument = serde_json::from_str(input)
        .map_err(|error| PlaybookLoadError::parse(format!("invalid playbook JSON: {error}")))?;
    validate_document(document)
}

pub fn embedded_playbooks() -> Result<&'static PlaybookSet, PlaybookLoadError> {
    static EMBEDDED: OnceLock<Result<PlaybookSet, PlaybookLoadError>> = OnceLock::new();
    match EMBEDDED.get_or_init(load_embedded_playbooks) {
        Ok(set) => Ok(set),
        Err(error) => Err(error.clone()),
    }
}

pub fn is_known_adjust_target(target: &str) -> bool {
    KNOWN_ADJUST_TARGETS.contains(&target)
}

pub fn playbook_reference_for_finding(kind: &FindingKind) -> Option<PlaybookReference> {
    let cards = embedded_playbooks().ok()?;
    cards.get(kind.as_str())?;
    PlaybookReference::new(kind.as_str()).ok()
}

fn load_embedded_playbooks() -> Result<PlaybookSet, PlaybookLoadError> {
    let set = load_playbook_cards_json(EMBEDDED_CARDS_JSON)?;
    let actual: BTreeSet<&str> = set.iter().map(|card| card.id.as_str()).collect();
    let expected: BTreeSet<&str> = EMBEDDED_PLAYBOOK_IDS.iter().copied().collect();
    if actual != expected || set.len() != EMBEDDED_PLAYBOOK_COUNT {
        let missing: Vec<_> = expected.difference(&actual).copied().collect();
        let extra: Vec<_> = actual.difference(&expected).copied().collect();
        return Err(PlaybookLoadError {
            issues: vec![PlaybookValidationIssue::document(format!(
                "embedded playbook inventory mismatch: missing {missing:?}, extra {extra:?}, count {}",
                set.len()
            ))],
        });
    }
    Ok(set)
}

fn validate_document(document: RawPlaybookDocument) -> Result<PlaybookSet, PlaybookLoadError> {
    let mut issues = Vec::new();
    match document.schema_version {
        Some(PLAYBOOK_SCHEMA_VERSION) => {}
        Some(version) => issues.push(PlaybookValidationIssue::document(format!(
            "unsupported schema_version {version}; expected {PLAYBOOK_SCHEMA_VERSION}"
        ))),
        None => issues.push(PlaybookValidationIssue::document(
            "missing field: schema_version",
        )),
    }
    let Some(raw_cards) = document.cards else {
        issues.push(PlaybookValidationIssue::document("missing field: cards"));
        return Err(PlaybookLoadError { issues });
    };

    let mut seen_ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut cards = Vec::new();
    for (index, raw) in raw_cards.into_iter().enumerate() {
        let card_id = raw.id.clone();
        if let Some(id) = card_id.as_deref().filter(|id| !id.trim().is_empty()) {
            if let Err(error) = validate_card_id(id, "playbook id", 64) {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("invalid playbook id: {error}"),
                ));
            }
            if let Some(first_index) = seen_ids.get(id) {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("duplicate id also used by card {first_index}"),
                ));
            } else {
                seen_ids.insert(id.to_owned(), index);
            }
        }

        validate_required_text(&mut issues, index, &card_id, "id", &raw.id);
        validate_required_text(&mut issues, index, &card_id, "title", &raw.title);
        validate_required_text(
            &mut issues,
            index,
            &card_id,
            "severity_hint",
            &raw.severity_hint,
        );
        validate_required_text(&mut issues, index, &card_id, "fires_when", &raw.fires_when);
        validate_required_text(&mut issues, index, &card_id, "not_when", &raw.not_when);
        validate_required_text(&mut issues, index, &card_id, "meaning", &raw.meaning);
        validate_required_text(&mut issues, index, &card_id, "why", &raw.why);
        validate_required_text(&mut issues, index, &card_id, "if_allowed", &raw.if_allowed);
        validate_required_text(&mut issues, index, &card_id, "if_blocked", &raw.if_blocked);
        validate_required_text(&mut issues, index, &card_id, "if_ignored", &raw.if_ignored);
        if raw.vars.is_none() {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                "missing field: vars",
            ));
        }
        if raw.steps.is_none() {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                "missing field: steps",
            ));
        }
        if raw.adjust.is_none() {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                "missing field: adjust",
            ));
        } else if let Some(raw_adjusts) = raw.adjust.as_ref() {
            for (adjust_index, raw_adjust) in raw_adjusts.iter().enumerate() {
                if raw_adjust.prefill_keys.is_none() {
                    issues.push(PlaybookValidationIssue::card(
                        index,
                        card_id.clone(),
                        format!(
                            "missing field: prefill_keys in adjust entry {}",
                            adjust_index + 1
                        ),
                    ));
                }
                if raw_adjust.actions.is_none() {
                    issues.push(PlaybookValidationIssue::card(
                        index,
                        card_id.clone(),
                        format!(
                            "missing field: actions in adjust entry {}",
                            adjust_index + 1
                        ),
                    ));
                }
            }
        }

        let vars = raw.vars.clone().unwrap_or_default();
        let steps = raw.steps.clone().unwrap_or_default();
        let adjust = raw
            .adjust
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|adjust| PlaybookAdjust {
                target: adjust.target.unwrap_or_default(),
                prefill_keys: adjust.prefill_keys.unwrap_or_default(),
                actions: adjust.actions.unwrap_or_default(),
                instruction: adjust.instruction.unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        for (step_index, step) in steps.iter().enumerate() {
            if step.trim().is_empty() {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("missing text in step {}", step_index + 1),
                ));
            } else if word_count(step) > MAX_CARD_TEXT_WORDS {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!(
                        "step {} is over the {MAX_CARD_TEXT_WORDS}-word limit",
                        step_index + 1
                    ),
                ));
            }
        }

        let severity_hint = raw
            .severity_hint
            .as_deref()
            .and_then(parse_severity)
            .unwrap_or(Severity::Low);
        if raw
            .severity_hint
            .as_deref()
            .is_some_and(|severity| parse_severity(severity).is_none())
        {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                "severity_hint must be Low, Medium or High",
            ));
        }

        let card = PlaybookCard {
            id: raw.id.clone().unwrap_or_default(),
            title: raw.title.clone().unwrap_or_default(),
            severity_hint,
            vars,
            fires_when: raw.fires_when.clone().unwrap_or_default(),
            not_when: raw.not_when.clone().unwrap_or_default(),
            meaning: raw.meaning.clone().unwrap_or_default(),
            why: raw.why.clone().unwrap_or_default(),
            if_allowed: raw.if_allowed.clone().unwrap_or_default(),
            if_blocked: raw.if_blocked.clone().unwrap_or_default(),
            if_ignored: raw.if_ignored.clone().unwrap_or_default(),
            steps,
            adjust,
        };
        validate_vars(&mut issues, index, &card);
        validate_adjust(&mut issues, index, &card);
        validate_variable_use(&mut issues, index, &card);
        validate_negation_consistency(&mut issues, index, &card);
        cards.push(card);
    }

    if issues.is_empty() {
        Ok(PlaybookSet::new(cards))
    } else {
        Err(PlaybookLoadError { issues })
    }
}

fn parse_severity(value: &str) -> Option<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        _ => None,
    }
}

fn validate_required_text(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card_id: &Option<String>,
    field: &'static str,
    value: &Option<String>,
) {
    let Some(value) = value.as_deref().filter(|value| !value.trim().is_empty()) else {
        let message = if field == "not_when" {
            "missing required not_when".to_owned()
        } else {
            format!("missing field: {field}")
        };
        issues.push(PlaybookValidationIssue::card(
            index,
            card_id.clone(),
            message,
        ));
        return;
    };
    if word_count(value) > MAX_CARD_TEXT_WORDS {
        issues.push(PlaybookValidationIssue::card(
            index,
            card_id.clone(),
            format!("{field} is over the {MAX_CARD_TEXT_WORDS}-word limit"),
        ));
    }
}

fn validate_vars(issues: &mut Vec<PlaybookValidationIssue>, index: usize, card: &PlaybookCard) {
    let mut seen = BTreeSet::new();
    for variable in &card.vars {
        if !valid_variable_name(variable) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("invalid variable name {variable:?}"),
            ));
        }
        if !seen.insert(variable) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("duplicate variable {variable}"),
            ));
        }
    }
}

fn validate_adjust(issues: &mut Vec<PlaybookValidationIssue>, index: usize, card: &PlaybookCard) {
    for (adjust_index, adjust) in card.adjust.iter().enumerate() {
        if adjust.target.trim().is_empty() {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("missing adjust target in adjust entry {}", adjust_index + 1),
            ));
        } else if !is_known_adjust_target(&adjust.target) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("unknown adjust target {}", adjust.target),
            ));
        }
        if adjust.instruction.trim().is_empty() {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("missing adjust instruction in entry {}", adjust_index + 1),
            ));
        } else if word_count(&adjust.instruction) > MAX_CARD_TEXT_WORDS {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!(
                    "adjust instruction in entry {} is over the {MAX_CARD_TEXT_WORDS}-word limit",
                    adjust_index + 1
                ),
            ));
        }
        validate_key_list(
            issues,
            index,
            card,
            adjust_index,
            "prefill key",
            &adjust.prefill_keys,
        );
        validate_key_list(issues, index, card, adjust_index, "action", &adjust.actions);
    }
}

fn validate_key_list(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
    adjust_index: usize,
    label: &str,
    values: &[String],
) {
    let mut seen = BTreeSet::new();
    for value in values {
        if let Err(error) = validate_lower_key(value, "adjust key", 96) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!(
                    "invalid {label} {value:?} in adjust entry {}: {error}",
                    adjust_index + 1
                ),
            ));
        }
        if !seen.insert(value) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!(
                    "duplicate {label} {value} in adjust entry {}",
                    adjust_index + 1
                ),
            ));
        }
    }
}

fn validate_variable_use(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    let declared: BTreeSet<&str> = card.vars.iter().map(String::as_str).collect();
    let mut used = BTreeSet::new();
    let mut malformed = false;
    for text in card_template_texts(card) {
        extract_placeholders(text, &mut used, &mut malformed);
    }
    for adjust in &card.adjust {
        for key in &adjust.prefill_keys {
            if declared.contains(key.as_str()) {
                used.insert(key.clone());
            }
        }
    }
    if malformed {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            "malformed variable placeholder",
        ));
    }
    for variable in &used {
        if !declared.contains(variable.as_str()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("undeclared variable {variable}"),
            ));
        }
    }
    for variable in declared {
        if !used.contains(variable) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("unused variable {variable}"),
            ));
        }
    }
}

fn validate_negation_consistency(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    let meaning_tokens = lowercase_words(&card.meaning);
    if !meaning_tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "not" | "no" | "never" | "cannot" | "without" | "cant"
        )
    }) {
        return;
    }
    let inversions = affirmative_inversions(&card.meaning);
    if inversions.is_empty() {
        return;
    }
    for (field, text) in [
        ("if_allowed", card.if_allowed.as_str()),
        ("if_blocked", card.if_blocked.as_str()),
        ("if_ignored", card.if_ignored.as_str()),
    ] {
        if inversions
            .iter()
            .any(|inversion| contains_word_phrase(text, inversion))
        {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("meaning negation contradicts {field}"),
            ));
        }
    }
}

fn card_template_texts(card: &PlaybookCard) -> Vec<&str> {
    let mut texts = vec![
        card.title.as_str(),
        card.fires_when.as_str(),
        card.not_when.as_str(),
        card.meaning.as_str(),
        card.why.as_str(),
        card.if_allowed.as_str(),
        card.if_blocked.as_str(),
        card.if_ignored.as_str(),
    ];
    texts.extend(card.steps.iter().map(String::as_str));
    texts.extend(card.adjust.iter().map(|adjust| adjust.instruction.as_str()));
    texts
}

fn valid_variable_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn word_count(value: &str) -> usize {
    value.split_whitespace().count()
}

fn extract_placeholders(template: &str, placeholders: &mut BTreeSet<String>, malformed: &mut bool) {
    let bytes = template.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                let after_open = index + 1;
                let Some(close_offset) = template[after_open..].find('}') else {
                    *malformed = true;
                    break;
                };
                let close = after_open + close_offset;
                let name = &template[after_open..close];
                if name.is_empty() || name.contains('{') || name.contains('}') {
                    *malformed = true;
                } else {
                    placeholders.insert(name.to_owned());
                }
                index = close + 1;
            }
            b'}' => {
                *malformed = true;
                index += 1;
            }
            _ => index += 1,
        }
    }
}

fn lowercase_words(text: &str) -> Vec<String> {
    let normalized = text
        .to_ascii_lowercase()
        .replace("can't", "cannot")
        .replace("won't", "will not")
        .replace("n't", " not");
    normalized
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn affirmative_inversions(text: &str) -> BTreeSet<String> {
    let tokens = lowercase_words(text);
    let mut inversions = BTreeSet::new();
    for (index, token) in tokens.iter().enumerate() {
        if token == "not" && index > 0 && index + 1 < tokens.len() {
            let mut end = index + 1;
            if matches!(tokens[end].as_str(), "a" | "an" | "the") && end + 1 < tokens.len() {
                end += 1;
            }
            if matches!(
                tokens[index - 1].as_str(),
                "can" | "could" | "would" | "should" | "must" | "may" | "might"
            ) && tokens[end] == "be"
                && end + 1 < tokens.len()
            {
                end += 1;
            }
            let affirmative_tail = tokens[index + 1..=end].join(" ");
            inversions.insert(format!("{} {affirmative_tail}", tokens[index - 1]));
        } else if token == "cannot" && index + 1 < tokens.len() {
            let mut end = index + 1;
            if tokens[end] == "be" && end + 1 < tokens.len() {
                end += 1;
            }
            let affirmative_tail = tokens[index + 1..=end].join(" ");
            if index > 0 {
                inversions.insert(format!("{} can {affirmative_tail}", tokens[index - 1]));
            }
            inversions.insert(format!("can {affirmative_tail}"));
        } else if matches!(token.as_str(), "never" | "no") && index + 2 < tokens.len() {
            inversions.insert(format!("{} {}", tokens[index + 1], tokens[index + 2]));
        } else if token == "without" && index + 1 < tokens.len() {
            inversions.insert(format!("with {}", tokens[index + 1]));
        }
    }
    inversions
}

fn contains_word_phrase(text: &str, phrase: &str) -> bool {
    let normalized = lowercase_words(text).join(" ");
    let phrase = lowercase_words(phrase).join(" ");
    !phrase.is_empty() && format!(" {normalized} ").contains(&format!(" {phrase} "))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaybookRenderError {
    MissingVariables(Vec<String>),
    MalformedTemplate,
    UnknownCardGroup(String),
}

impl Display for PlaybookRenderError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingVariables(variables) => {
                write!(
                    formatter,
                    "missing fact values for variables: {}",
                    variables.join(", ")
                )
            }
            Self::MalformedTemplate => formatter.write_str("malformed playbook variable template"),
            Self::UnknownCardGroup(id) => write!(formatter, "unknown playbook card group for {id}"),
        }
    }
}

impl Error for PlaybookRenderError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RenderedPlaybookCard {
    pub id: String,
    pub title: String,
    pub severity_hint: Severity,
    pub fires_when: String,
    pub not_when: String,
    pub meaning: String,
    pub why: String,
    pub consequence_labels: ConsequenceLabels,
    pub if_allowed: String,
    pub if_blocked: String,
    pub if_ignored: String,
    pub steps: Vec<String>,
    pub adjust: Vec<PlaybookAdjust>,
}

pub fn render_playbook_card(
    card: &PlaybookCard,
    facts: &FactMap,
) -> Result<RenderedPlaybookCard, PlaybookRenderError> {
    let Some(consequence_labels) = card.consequence_labels() else {
        return Err(PlaybookRenderError::UnknownCardGroup(card.id.clone()));
    };
    let mut missing = BTreeSet::new();
    let mut malformed = false;
    let title = render_template(&card.title, facts, &mut missing, &mut malformed);
    let fires_when = render_template(&card.fires_when, facts, &mut missing, &mut malformed);
    let not_when = render_template(&card.not_when, facts, &mut missing, &mut malformed);
    let meaning = render_template(&card.meaning, facts, &mut missing, &mut malformed);
    let why = render_template(&card.why, facts, &mut missing, &mut malformed);
    let if_allowed = render_template(&card.if_allowed, facts, &mut missing, &mut malformed);
    let if_blocked = render_template(&card.if_blocked, facts, &mut missing, &mut malformed);
    let if_ignored = render_template(&card.if_ignored, facts, &mut missing, &mut malformed);
    let steps = card
        .steps
        .iter()
        .map(|step| render_template(step, facts, &mut missing, &mut malformed))
        .collect();
    let adjust = card
        .adjust
        .iter()
        .map(|adjust| PlaybookAdjust {
            target: adjust.target.clone(),
            prefill_keys: adjust.prefill_keys.clone(),
            actions: adjust.actions.clone(),
            instruction: render_template(&adjust.instruction, facts, &mut missing, &mut malformed),
        })
        .collect();
    if malformed {
        return Err(PlaybookRenderError::MalformedTemplate);
    }
    if !missing.is_empty() {
        return Err(PlaybookRenderError::MissingVariables(
            missing.into_iter().collect(),
        ));
    }
    Ok(RenderedPlaybookCard {
        id: card.id.clone(),
        title,
        severity_hint: card.severity_hint,
        fires_when,
        not_when,
        meaning,
        why,
        consequence_labels,
        if_allowed,
        if_blocked,
        if_ignored,
        steps,
        adjust,
    })
}

pub fn stable_rendered_output(rendered: &RenderedPlaybookCard) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "title: {}", rendered.title);
    let _ = writeln!(
        output,
        "severity_hint: {}",
        severity_text(rendered.severity_hint)
    );
    let _ = writeln!(output, "fires_when: {}", rendered.fires_when);
    let _ = writeln!(output, "not_when: {}", rendered.not_when);
    let _ = writeln!(output, "meaning: {}", rendered.meaning);
    let _ = writeln!(output, "why: {}", rendered.why);
    let _ = writeln!(
        output,
        "if_allowed_label: {}",
        rendered.consequence_labels.if_allowed
    );
    let _ = writeln!(output, "if_allowed: {}", rendered.if_allowed);
    let _ = writeln!(
        output,
        "if_blocked_label: {}",
        rendered.consequence_labels.if_blocked
    );
    let _ = writeln!(output, "if_blocked: {}", rendered.if_blocked);
    let _ = writeln!(
        output,
        "if_ignored_label: {}",
        rendered.consequence_labels.if_ignored
    );
    let _ = writeln!(output, "if_ignored: {}", rendered.if_ignored);
    for (index, step) in rendered.steps.iter().enumerate() {
        let _ = writeln!(output, "step {}: {}", index + 1, step);
    }
    for (index, adjust) in rendered.adjust.iter().enumerate() {
        let _ = writeln!(output, "adjust {} target: {}", index + 1, adjust.target);
        let _ = writeln!(
            output,
            "adjust {} prefill_keys: {}",
            index + 1,
            adjust.prefill_keys.join(",")
        );
        let _ = writeln!(
            output,
            "adjust {} actions: {}",
            index + 1,
            adjust.actions.join(",")
        );
        let _ = writeln!(
            output,
            "adjust {} instruction: {}",
            index + 1,
            adjust.instruction
        );
    }
    output
}

fn severity_text(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
    }
}

fn render_template(
    template: &str,
    facts: &FactMap,
    missing: &mut BTreeSet<String>,
    malformed: &mut bool,
) -> String {
    let mut output = String::with_capacity(template.len());
    let mut cursor = 0;
    while let Some(open_offset) = template[cursor..].find('{') {
        let open = cursor + open_offset;
        output.push_str(&template[cursor..open]);
        let after_open = open + 1;
        let Some(close_offset) = template[after_open..].find('}') else {
            *malformed = true;
            output.push_str(&template[open..]);
            cursor = template.len();
            break;
        };
        let close = after_open + close_offset;
        let name = &template[after_open..close];
        if name.is_empty() || name.contains('{') || name.contains('}') {
            *malformed = true;
            output.push_str(&template[open..=close]);
        } else if let Ok(key) = FactKey::new(name) {
            if let Some(value) = facts.get(&key) {
                output.push_str(&fact_value_text(value));
            } else {
                missing.insert(name.to_owned());
                output.push_str(&template[open..=close]);
            }
        } else {
            *malformed = true;
            output.push_str(&template[open..=close]);
        }
        cursor = close + 1;
    }
    output.push_str(&template[cursor..]);
    output
}

fn fact_value_text(value: &FactValue) -> String {
    match value {
        FactValue::Text(value) => value.clone(),
        FactValue::Integer(value) => value.to_string(),
        FactValue::Boolean(value) => value.to_string(),
        FactValue::TimestampUnixMs(value) => value.to_string(),
        FactValue::DurationMs(value) => value.to_string(),
        FactValue::TextList(values) => values.join(", "),
        FactValue::IntegerList(values) => {
            let mut output = String::new();
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                let _ = write!(output, "{value}");
            }
            output
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::facts::FactKey;
    use serde_json::json;

    fn sample_value(variable: &str) -> FactValue {
        match variable {
            "days" => FactValue::Integer(45),
            "count" => FactValue::Integer(7),
            "port" => FactValue::Integer(5900),
            "score" => FactValue::Integer(35),
            "minutes" => FactValue::Integer(10),
            "old_score" => FactValue::Integer(80),
            "new_score" => FactValue::Integer(35),
            "attempts" => FactValue::Integer(3),
            "hours" => FactValue::Integer(24),
            "bad_lines" => FactValue::Integer(6),
            "rule_name" => FactValue::Text("sample-rule".into()),
            "other_rule_name" => FactValue::Text("other-rule".into()),
            "shadow_rule_name" => FactValue::Text("shadow-rule".into()),
            "direction" => FactValue::Text("outgoing".into()),
            "protocol" => FactValue::Text("tcp".into()),
            "since" => FactValue::Text("2026-12-17 12:00".into()),
            "port_range" => FactValue::Text("1000-2000".into()),
            "app_path" => FactValue::Text("/opt/sample-app".into()),
            "device_name" => FactValue::Text("sample-device".into()),
            "other_device_name" => FactValue::Text("other-device".into()),
            "service_name" => FactValue::Text("sample-service".into()),
            "app" => FactValue::Text("sample-app".into()),
            "ip" => FactValue::Text("192.0.2.10".into()),
            "list_name" => FactValue::Text("sample-list".into()),
            "domain" => FactValue::Text("example.test".into()),
            "item" => FactValue::Text("sample-item".into()),
            "factor" => FactValue::Text("sample-factor".into()),
            "destination" => FactValue::Text("destination.example.test".into()),
            "reason" => FactValue::Text("sample reason".into()),
            "resolver" => FactValue::Text("192.0.2.53".into()),
            "pattern" => FactValue::Text("*.example.test".into()),
            "vendor" => FactValue::Text("Sample Vendor".into()),
            "mac" => FactValue::Text("02:00:00:00:00:01".into()),
            "category" => FactValue::Text("banking".into()),
            "backend" => FactValue::Text("nftables".into()),
            "warnings" => FactValue::Text("sample warning".into()),
            "error" => FactValue::Text("sample error".into()),
            "firewall_rule_count" | "blocked_count_24h" => FactValue::Integer(200),
            "retained_forwarded_source_count" => FactValue::Integer(128),
            "hits"
            | "hit_count"
            | "encrypted_dns_failure_count"
            | "upstream_error_count"
            | "omitted_list_row_count" => FactValue::Integer(3),
            "inbound_open_port_count" => FactValue::Integer(100),
            "group" => FactValue::Text("sample-group".into()),
            "group_rule_count" | "mdns_service_count" => FactValue::Integer(5),
            "device_kind" => FactValue::Text("unknown".into()),
            "confidence" => FactValue::Integer(30),
            "address" => FactValue::Text("192.0.2.20".into()),
            "addresses" => FactValue::TextList(vec!["192.0.2.20".into(), "192.0.2.21".into()]),
            "hostname" => FactValue::Text("sample-hostname".into()),
            "network_device_count" => FactValue::Integer(512),
            "retained_query_row_count" => FactValue::Integer(500),
            "ipv4_address_count" | "unavailable_check_count" | "gateway_count" => {
                FactValue::Integer(2)
            }
            "omitted_scorecard_row_count"
            | "omitted_personal_entry_count"
            | "omitted_threat_hit_row_count"
            | "omitted_tls_flow_row_count" => FactValue::Integer(12),
            "retained_blocked_row_count" => FactValue::Integer(100),
            "threat_kind" => FactValue::Text("ip".into()),
            "value" => FactValue::Text("192.0.2.10".into()),
            "blocked_count_hour" => FactValue::Integer(20),
            "blocked_percent" => FactValue::Integer(40),
            "retained_query_count" | "distinct_blocked_domain_count" => FactValue::Integer(50),
            "mode" => FactValue::Text("BlockedOnly".into()),
            "until" => FactValue::Text("2026-12-17 12:30".into()),
            "processes" => FactValue::TextList(vec!["sample-app".into(), "other-app".into()]),
            "inspect_domain" => FactValue::Text("inspect.example.test".into()),
            "tls_scope_count" => FactValue::Integer(256),
            "window_minutes" => FactValue::Integer(60),
            _ => FactValue::Text(format!("sample-{variable}")),
        }
    }

    fn sample_facts(card: &PlaybookCard) -> FactMap {
        card.vars
            .iter()
            .filter_map(|variable| {
                FactKey::new(variable)
                    .ok()
                    .map(|key| (key, sample_value(variable)))
            })
            .collect()
    }

    fn valid_card(id: &str) -> serde_json::Value {
        json!({
            "id": id,
            "title": "Test card",
            "severity_hint": "Low",
            "vars": ["name"],
            "fires_when": "The test fact is present.",
            "not_when": "The user approved it.",
            "meaning": "The item {name} is present.",
            "why": "This is a controlled test card.",
            "if_allowed": "The item stays as it is.",
            "if_blocked": "Changing it removes the test state.",
            "if_ignored": "The item stays present.",
            "steps": ["Review the item."],
            "adjust": [{
                "target": "firewall_rule_editor",
                "prefill_keys": ["rule_id"],
                "actions": ["disable"],
                "instruction": "Open the rule editor and review the item."
            }]
        })
    }

    fn lint_messages(document: serde_json::Value) -> Vec<String> {
        load_playbook_cards_json(&serde_json::to_string(&document).expect("document serializes"))
            .expect_err("document should fail lint")
            .issues
            .iter()
            .map(|issue| issue.message.clone())
            .collect()
    }

    #[test]
    fn embedded_playbooks_load_exactly_once() {
        let set = embedded_playbooks().expect("embedded playbooks lint clean");
        assert_eq!(set.len(), EMBEDDED_PLAYBOOK_COUNT);
        assert_eq!(set.len(), 150);
        let ids: Vec<&str> = set.iter().map(|card| card.id.as_str()).collect();
        assert_eq!(ids.as_slice(), EMBEDDED_PLAYBOOK_IDS);
        for id in EMBEDDED_PLAYBOOK_IDS {
            assert!(set.get(id).is_some(), "missing embedded card {id}");
        }
        assert!(set.iter().all(|card| card.consequence_labels().is_some()));
    }

    #[test]
    fn consequence_labels_follow_the_ai100_group_table() {
        assert_eq!(
            PlaybookGroup::RulesPolicy.consequence_labels().if_allowed,
            "If you keep it as it is"
        );
        assert_eq!(
            PlaybookGroup::Threats.consequence_labels().if_blocked,
            "If you block it"
        );
        assert_eq!(
            PlaybookGroup::DnsAdblock.consequence_labels().if_allowed,
            "If you leave it as it is"
        );
        assert_eq!(
            PlaybookGroup::Network.consequence_labels().if_allowed,
            "If you trust it"
        );
        assert_eq!(
            PlaybookGroup::TlsInspection.consequence_labels().if_allowed,
            "If you keep it on"
        );
        assert_eq!(
            PlaybookGroup::TlsInspection.consequence_labels().if_ignored,
            "If you ignore this"
        );
    }

    #[test]
    fn lint_rejects_undeclared_and_unused_variables() {
        let mut undeclared = valid_card("PB-T99");
        undeclared["meaning"] = json!("The item {other_name} is present.");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [undeclared]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("undeclared variable other_name"))
        );
        assert!(
            messages
                .iter()
                .any(|message| message.contains("unused variable name"))
        );

        let mut unused = valid_card("PB-T99");
        unused["vars"] = json!(["name", "extra"]);
        let messages = lint_messages(json!({"schema_version": 1, "cards": [unused]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("unused variable extra"))
        );
    }

    #[test]
    fn lint_rejects_missing_fields_word_overflow_unknown_adjust_and_duplicate_ids() {
        let mut missing = valid_card("PB-T99");
        missing.as_object_mut().expect("object").remove("why");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [missing]}));
        assert!(
            messages
                .iter()
                .any(|message| message == "missing field: why")
        );

        let mut long = valid_card("PB-T99");
        long["why"] = json!(vec!["word"; MAX_CARD_TEXT_WORDS + 1].join(" "));
        let messages = lint_messages(json!({"schema_version": 1, "cards": [long]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("why is over the 80-word limit"))
        );

        let mut missing_nested = valid_card("PB-T99");
        missing_nested["adjust"][0]
            .as_object_mut()
            .expect("adjust object")
            .remove("prefill_keys");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_nested]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("missing field: prefill_keys"))
        );

        let mut missing_instruction = valid_card("PB-T99");
        missing_instruction["adjust"][0]
            .as_object_mut()
            .expect("adjust object")
            .remove("instruction");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_instruction]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("missing adjust instruction"))
        );

        let mut unknown = valid_card("PB-T99");
        unknown["adjust"][0]["target"] = json!("not_a_real_editor");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [unknown]}));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("unknown adjust target not_a_real_editor"))
        );

        let messages = lint_messages(json!({
            "schema_version": 1,
            "cards": [valid_card("PB-T99"), valid_card("PB-T99")]
        }));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("duplicate id"))
        );
    }

    #[test]
    fn lint_requires_not_when_and_rejects_negation_contradictions() {
        let mut missing_not_when = valid_card("PB-T99");
        missing_not_when["not_when"] = json!("");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [missing_not_when]}));
        assert!(
            messages
                .iter()
                .any(|message| message == "missing required not_when")
        );

        let mut contradiction = valid_card("PB-T99");
        contradiction["meaning"] = json!("The item {name} is not encrypted.");
        contradiction["if_allowed"] = json!("The item is encrypted while this stays unchanged.");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [contradiction]}));
        assert!(
            messages
                .iter()
                .any(|message| message == "meaning negation contradicts if_allowed")
        );

        let mut cannot_contradiction = valid_card("PB-T99");
        cannot_contradiction["meaning"] = json!("The item {name} cannot connect.");
        cannot_contradiction["if_allowed"] =
            json!("The item can connect while this stays unchanged.");
        let messages = lint_messages(json!({"schema_version": 1, "cards": [cannot_contradiction]}));
        assert!(
            messages
                .iter()
                .any(|message| message == "meaning negation contradicts if_allowed")
        );

        let mut consistent = valid_card("PB-T99");
        consistent["meaning"] = json!("The item {name} is not encrypted.");
        consistent["if_allowed"] = json!("The item stays unencrypted.");
        assert!(
            load_playbook_cards_json(
                &serde_json::to_string(&json!({
                    "schema_version": 1,
                    "cards": [consistent]
                }))
                .expect("document serializes")
            )
            .is_ok(),
            "a corrective rather than contradictory consequence must pass"
        );
    }

    #[test]
    fn rendering_fills_typed_values_and_reports_missing_variables() {
        let set = embedded_playbooks().expect("embedded playbooks");
        let card = set.get("PB-R01").expect("PB-R01");
        let rendered = render_playbook_card(card, &sample_facts(card)).expect("render PB-R01");
        assert_eq!(
            rendered.meaning,
            "The rule sample-rule has not matched any traffic for 45 days."
        );
        let incomplete = FactMap::new();
        assert_eq!(
            render_playbook_card(card, &incomplete),
            Err(PlaybookRenderError::MissingVariables(vec![
                "days".into(),
                "rule_name".into()
            ]))
        );
    }

    #[test]
    fn all_embedded_cards_render_stable_golden_output() {
        let set = embedded_playbooks().expect("embedded playbooks");
        let mut actual = String::new();
        for card in set.iter() {
            let rendered = render_playbook_card(card, &sample_facts(card))
                .unwrap_or_else(|error| panic!("{} did not render: {error}", card.id));
            let _ = writeln!(actual, "=== {} ===", card.id);
            actual.push_str(&stable_rendered_output(&rendered));
        }
        assert_eq!(actual, include_str!("golden-renders.txt"));
    }

    #[test]
    fn finding_card_coverage_reports_cardless_kinds() {
        let set = embedded_playbooks().expect("embedded playbooks");
        let present = FindingKind::new("PB-R01").expect("valid kind");
        let missing = FindingKind::new("PB-T99").expect("valid kind");
        assert!(set.missing_finding_cards([&present]).is_empty());
        assert_eq!(
            set.missing_finding_cards([&missing]),
            vec!["PB-T99".to_owned()]
        );
        assert!(playbook_reference_for_finding(&present).is_some());
        assert!(playbook_reference_for_finding(&missing).is_none());
    }
}
