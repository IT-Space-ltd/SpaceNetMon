use super::facts::{FactMap, fact_value_text};
use super::findings::{FindingKind, Severity};
use super::glossary::{
    markdown_escape_plain, merge_glossary_term_ids, render_template_with_glossary,
};
use super::{AssistantTypeError, validate_card_id, validate_lower_key};
use crate::service_install::text::{ASSISTANT_MACOS_NO_PROGRAM_RULES_KEY, ui_text};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter, Write as _};
use std::sync::OnceLock;

pub const PLAYBOOK_SCHEMA_VERSION: u32 = 2;
pub const MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION: u32 = 1;
pub const MAX_CARD_TEXT_WORDS: usize = 80;
pub const MAX_CARD_EVIDENCE_FACT_IDS: usize = 5;
pub const MAX_CARD_CONFIDENCE_FACT_RULES: usize = 5;
pub const MAX_CARD_RELATED_IDS: usize = 3;
pub const MAX_CARD_SUGGESTED_OPTION_IDS: usize = 3;
pub const SUGGESTED_OPTION_KEEP_WATCHING: &str = "keep_watching";
pub const SUGGESTED_OPTION_MUTE_APP: &str = "mute_app";
pub const STARTING_PLAYBOOK_COUNT: usize = 44;

const FORBIDDEN_CARD_WORDS: &[&str] = &[
    "safe",
    "secure",
    "dangerous",
    "malware",
    "hacked",
    "infected",
    "trusted",
    "virus",
];

const LEGACY_APPROVED_FORBIDDEN_TEXT_SHA256: &[(&str, &str, &str)] = &[
    (
        "PB-R05",
        "not_when",
        "ecf3a55aae67a121050ef72bf6cac0a0e6af211b171ed69f91fdf12907dfb591",
    ),
    (
        "PB-R11",
        "if_blocked",
        "55f4ba947e964e3a6fcd48469b55c5c517eea8a0cb7f6d0675fdada0c0c5974f",
    ),
    (
        "PB-R13",
        "if_blocked",
        "baf2afd9cdeb9d92ba89d681462f6db883ae82c186f3b251eeba70fdd3711223",
    ),
    (
        "PB-R16",
        "not_when",
        "3917626e712aad3b1e6247a6a473be7869ad9ed32ca5c72b0ad6d1a6a6e9fc10",
    ),
    (
        "PB-T01",
        "why",
        "c36adb2368a8e881cac3eedee8355c52a79db7e4ec723a48f8b3b9a4fc9f4471",
    ),
    (
        "PB-T02",
        "fires_when",
        "7ef56017f0fc3aa69fdd53aecaa003c7db528fafb86a35fa11335c0e4ce96caf",
    ),
    (
        "PB-T02",
        "why",
        "e23e3126e3f6dddea8b6cb273e1cb5e2fa729ae1e10184cc1add08401d006067",
    ),
    (
        "PB-T03",
        "not_when",
        "9ac40fb9dc61414a42967f842b7aeffa6a7d07fc592105cf8e4dbedabc957e38",
    ),
    (
        "PB-T03",
        "steps",
        "36abc350986583f1b12fb81e6b893cc394d018a650d93d72652885fb36b96231",
    ),
    (
        "PB-T06",
        "why",
        "5e29e325f6a6135996c1be4989c65cd552f006658203bb3581a796b309180907",
    ),
    (
        "PB-T07",
        "steps",
        "cb5411bb5acae7ce60887ead114f01736c67dc9bfc57e34eb2b1511ed1a8a7ea",
    ),
    (
        "PB-T08",
        "fires_when",
        "ce439f4eadc3001fa6b77cba8932ddacb1cfa1280dea33d0936f227918563a00",
    ),
    (
        "PB-L01",
        "title",
        "8c62f2eb53ff27607ead33a77d1f4a807623050b182d2eef9e278a23fc282e39",
    ),
    (
        "PB-L01",
        "meaning",
        "ebb7a310f9cd5ddb12bbecc661310b7a0b669e6359d36d52fa3e20fc556ed59a",
    ),
    (
        "PB-R19",
        "steps",
        "fe7b00034ad6c8e2ee00576c847ea7f820871d7299225f69fc8b961db8294bb2",
    ),
    (
        "PB-R44",
        "not_when",
        "6ab8b0a55e287ebabe843c62e64583f16ce974454662ebeea8e25b11043a9101",
    ),
    (
        "PB-T14",
        "title",
        "631604c44e41d25f735df8f2e87b50683eaad2cbcbb82989768b6ac11f64c74e",
    ),
    (
        "PB-T14",
        "fires_when",
        "f738bd48e6e66d4c8d260f2959657d3a6bc5b6011f8f4528d7e97cf68c6a5d6e",
    ),
    (
        "PB-T14",
        "meaning",
        "d7c80f82dcb0a0f94c4a4317c54ed34303749c16a1bbe6bbe714895937ca48c4",
    ),
    (
        "PB-T15",
        "why",
        "4a58aca3616c800a2ee6e7c1753e69e7db6a96baeb06381d8b95878c093c585b",
    ),
    (
        "PB-T22",
        "steps",
        "0ba6d33427fd434fd4a6cffd4552eaab839f4a93fc7892431898ee16520034ee",
    ),
    (
        "PB-T27",
        "why",
        "7e70f61dfc1a972c7dd41568e9c3aa84c9a9e7865425fd7f0483c7713be292f4",
    ),
    (
        "PB-T27",
        "steps",
        "6594dac58e2f281013c8ffbd95487fe1b7fdcad7726595f9405b3c50075700fe",
    ),
    (
        "PB-T28",
        "why",
        "93490322d65ec84cb73db0c219d6370ddaee626e6452ccf619663c8ae33ba4d0",
    ),
    (
        "PB-D15",
        "if_blocked",
        "c8fa3e13c2f79c196cfb49a2efa11440021dad70e818f1b2604c1f8808e3b29e",
    ),
    (
        "PB-N15",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N16",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N17",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N18",
        "why",
        "06550c84dba0fece38b482d5ebe81a4bbebe14f4dcd5bd067e562786ddbe6b53",
    ),
    (
        "PB-N18",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N19",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N20",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N21",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-N22",
        "if_ignored",
        "58ce3612f7a7cd26c52fb2db73b82026a0c1d0263c8b7f9f7effbb6c2251be31",
    ),
    (
        "PB-L06",
        "why",
        "163a7e2a9416854c5778c0a6476b9a7a8cdfeead2adeca861b8ec5bfc4496683",
    ),
];

pub const STARTING_PLAYBOOK_IDS: &[&str] = &[
    "PB-R01", "PB-R02", "PB-R03", "PB-R04", "PB-R05", "PB-R06", "PB-R07", "PB-R08", "PB-R09",
    "PB-R10", "PB-R11", "PB-R12", "PB-R13", "PB-R14", "PB-R15", "PB-R16", "PB-T01", "PB-T02",
    "PB-T03", "PB-T04", "PB-T05", "PB-T06", "PB-T07", "PB-T08", "PB-T09", "PB-T10", "PB-T11",
    "PB-T12", "PB-D01", "PB-D02", "PB-D03", "PB-D04", "PB-D05", "PB-D06", "PB-D07", "PB-D08",
    "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-N05", "PB-L01", "PB-L02", "PB-L03",
];

pub const ORIGINAL_PLAYBOOK_COUNT: usize = 150;
pub const CATALOG_PLAYBOOK_COUNT: usize = 5;
pub const BASELINE_PURPOSE_PLAYBOOK_COUNT: usize = 5;
pub const BATCH3_PLAYBOOK_COUNT: usize = 19;
pub const EMBEDDED_PLAYBOOK_COUNT: usize = ORIGINAL_PLAYBOOK_COUNT
    + CATALOG_PLAYBOOK_COUNT
    + BASELINE_PURPOSE_PLAYBOOK_COUNT
    + BATCH3_PLAYBOOK_COUNT;

/// Owner-approved duplicate retirements. The retired card remains embedded so
/// the approved playbook and golden-render bytes stay stable, but it is not an
/// evaluatable finding kind; the replacement card is the implemented batch-2
/// card that covers the same condition.
pub const RETIRED_DUPLICATE_PLAYBOOKS: &[(&str, &str)] =
    &[("PB-T08", "PB-T16"), ("PB-T11", "PB-T23")];

pub fn retired_duplicate_replacement(card_id: &str) -> Option<&'static str> {
    for &(retired, replacement) in RETIRED_DUPLICATE_PLAYBOOKS {
        if retired == card_id {
            return Some(replacement);
        }
    }
    None
}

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
    "PB-L08", "PB-L09", "PB-L10", "PB-L11", "PB-L12", "PB-L13", "PB-C01", "PB-C03", "PB-C04",
    "PB-C05", "PB-C06", "PB-B03", "PB-B04", "PB-U01", "PB-U02", "PB-U03", "PB-Y01", "PB-Y02",
    "PB-Y03", "PB-Y04", "PB-Y05", "PB-Y06", "PB-K01", "PB-K02", "PB-K03", "PB-K04", "PB-N26",
    "PB-N27", "PB-N28", "PB-H01", "PB-H02", "PB-H03", "PB-H04", "PB-H05", "PB-H06",
];

pub const KNOWN_ADJUST_TARGETS: &[&str] = &[
    "adblock_allow_list",
    "adblock_custom_block_list",
    "adblock_list_settings",
    "app_details",
    "assistant_settings",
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
const EMBEDDED_CATALOG_CARDS_JSON: &str = include_str!("catalog-cards.json");
const EMBEDDED_BASELINE_PURPOSE_CARDS_JSON: &str = include_str!("baseline-purpose-cards.json");
const EMBEDDED_BATCH3_CARDS_JSON: &str = include_str!("batch3-cards.json");
const MACOS_FLAGGED_CARDS_LIST: &str = include_str!("../../../../../macos-flagged-cards.txt");
const MACOS_REVIEWED_NOT_FLAGGED_LIST: &str =
    include_str!("../../../../../macos-reviewed-not-flagged.txt");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaybookPlatform {
    #[default]
    Linux,
    Macos,
    Windows,
    Other,
}

impl PlaybookPlatform {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "linux" => Self::Linux,
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            _ => Self::Other,
        }
    }

    fn is_macos(self) -> bool {
        self == Self::Macos
    }
}

pub fn is_batch3_playbook_id(id: &str) -> bool {
    matches!(
        id,
        "PB-Y01"
            | "PB-Y02"
            | "PB-Y03"
            | "PB-Y04"
            | "PB-Y05"
            | "PB-Y06"
            | "PB-K01"
            | "PB-K02"
            | "PB-K03"
            | "PB-K04"
            | "PB-N26"
            | "PB-N27"
            | "PB-N28"
            | "PB-H01"
            | "PB-H02"
            | "PB-H03"
            | "PB-H04"
            | "PB-H05"
            | "PB-H06"
    )
}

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
    Catalog,
    Baseline,
    Purpose,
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
        } else if id.starts_with("PB-C") {
            Some(Self::Catalog)
        } else if id.starts_with("PB-B") {
            Some(Self::Baseline)
        } else if id.starts_with("PB-U") {
            Some(Self::Purpose)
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
            Self::Catalog | Self::Baseline | Self::Purpose => ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookEvidenceGroup {
    Identity,
    Destination,
    Behaviour,
    Protocol,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookEvidenceStrength {
    Strong,
    Weak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PlaybookConfidenceFactRule {
    pub group: PlaybookEvidenceGroup,
    pub strength: PlaybookEvidenceStrength,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookCard {
    pub schema_version: u32,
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
    pub evidence: Vec<String>,
    pub confidence_rule: BTreeMap<String, PlaybookConfidenceFactRule>,
    pub related: Vec<String>,
    pub false_positive: Option<String>,
    pub suggest: Vec<String>,
}

impl PlaybookCard {
    pub fn group(&self) -> Option<PlaybookGroup> {
        PlaybookGroup::from_card_id(&self.id)
    }

    pub fn consequence_labels(&self) -> Option<ConsequenceLabels> {
        if is_batch3_playbook_id(&self.id) {
            return Some(ConsequenceLabels {
                if_allowed: "If you allow it",
                if_blocked: "If you block it",
                if_ignored: "If you ignore this",
            });
        }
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

#[derive(Clone, Debug, Default, Deserialize)]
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
    #[serde(default, deserialize_with = "deserialize_strict_optional")]
    evidence: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_strict_optional")]
    confidence_rule: Option<BTreeMap<String, RawPlaybookConfidenceFactRule>>,
    #[serde(default, deserialize_with = "deserialize_strict_optional")]
    related: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_strict_optional")]
    false_positive: Option<String>,
    #[serde(default, deserialize_with = "deserialize_strict_optional")]
    suggest: Option<Vec<String>>,
}

fn deserialize_strict_optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPlaybookConfidenceFactRule {
    group: Option<String>,
    strength: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPlaybookAdjust {
    target: Option<String>,
    prefill_keys: Option<Vec<String>>,
    actions: Option<Vec<String>>,
    instruction: Option<String>,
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

pub fn macos_no_program_rules_note() -> &'static str {
    ui_text(ASSISTANT_MACOS_NO_PROGRAM_RULES_KEY)
}

fn committed_static_list_ids(input: &'static str) -> BTreeSet<&'static str> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

pub fn macos_no_program_rules_note_flagged(card_id: &str) -> bool {
    static FLAGGED: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    FLAGGED
        .get_or_init(|| committed_static_list_ids(MACOS_FLAGGED_CARDS_LIST))
        .contains(card_id)
}

pub fn macos_committed_note_list_counts() -> (usize, usize) {
    (
        committed_static_list_ids(MACOS_FLAGGED_CARDS_LIST).len(),
        committed_static_list_ids(MACOS_REVIEWED_NOT_FLAGGED_LIST).len(),
    )
}

fn parse_committed_card_list(input: &str, label: &str) -> (BTreeSet<String>, Vec<String>) {
    let mut ids = BTreeSet::new();
    let mut errors = Vec::new();
    for (index, line) in input.lines().enumerate() {
        let line_number = index + 1;
        if line.trim().is_empty() {
            errors.push(format!("{label} line {line_number} is empty"));
            continue;
        }
        if line != line.trim() {
            errors.push(format!(
                "{label} line {line_number} has surrounding whitespace"
            ));
        }
        let id = line.trim();
        if let Err(error) = validate_card_id(id, "macOS note list card id", 64) {
            errors.push(format!(
                "{label} line {line_number} has invalid card id {id:?}: {error}"
            ));
            continue;
        }
        if !ids.insert(id.to_string()) {
            errors.push(format!("{label} contains duplicate card id {id}"));
        }
    }
    (ids, errors)
}

fn matches_macos_note_review_text_rule(card: &PlaybookCard) -> bool {
    card.if_blocked.contains("{app}")
        || card
            .steps
            .iter()
            .any(|step| step.to_lowercase().contains("block"))
}

fn macos_note_list_validation_errors_for(
    cards: &PlaybookSet,
    flagged_input: &str,
    reviewed_input: &str,
) -> Vec<String> {
    let (flagged, mut errors) = parse_committed_card_list(flagged_input, "macos-flagged-cards.txt");
    let (reviewed, reviewed_errors) =
        parse_committed_card_list(reviewed_input, "macos-reviewed-not-flagged.txt");
    errors.extend(reviewed_errors);

    for id in flagged.intersection(&reviewed) {
        errors.push(format!("card id {id} is in both macOS note review lists"));
    }
    for id in flagged.iter().chain(reviewed.iter()) {
        if cards.get(id).is_none() {
            errors.push(format!("macOS note review list id {id} does not exist"));
        }
    }
    for &(retired, _) in RETIRED_DUPLICATE_PLAYBOOKS {
        if flagged.contains(retired) {
            errors.push(format!(
                "retired card {retired} must not be in the macOS flagged list"
            ));
        }
    }
    for card in cards.iter() {
        if matches_macos_note_review_text_rule(card)
            && !flagged.contains(&card.id)
            && !reviewed.contains(&card.id)
        {
            errors.push(format!(
                "card {} matches the macOS review text rule but is in neither committed list",
                card.id
            ));
        }
    }
    errors.sort();
    errors.dedup();
    errors
}

fn macos_note_list_validation_errors(cards: &PlaybookSet) -> Vec<String> {
    macos_note_list_validation_errors_for(
        cards,
        MACOS_FLAGGED_CARDS_LIST,
        MACOS_REVIEWED_NOT_FLAGGED_LIST,
    )
}

pub fn is_known_adjust_target(target: &str) -> bool {
    KNOWN_ADJUST_TARGETS.contains(&target)
}

pub fn playbook_reference_for_finding(kind: &FindingKind) -> Option<PlaybookReference> {
    if retired_duplicate_replacement(kind.as_str()).is_some() {
        return None;
    }
    let cards = embedded_playbooks().ok()?;
    cards.get(kind.as_str())?;
    PlaybookReference::new(kind.as_str()).ok()
}

fn load_embedded_playbooks() -> Result<PlaybookSet, PlaybookLoadError> {
    let original = load_playbook_cards_json(EMBEDDED_CARDS_JSON)?;
    let catalog = load_playbook_cards_json(EMBEDDED_CATALOG_CARDS_JSON)?;
    let baseline_purpose = load_playbook_cards_json(EMBEDDED_BASELINE_PURPOSE_CARDS_JSON)?;
    let batch3 = load_playbook_cards_json(EMBEDDED_BATCH3_CARDS_JSON)?;
    if original.len() != ORIGINAL_PLAYBOOK_COUNT
        || catalog.len() != CATALOG_PLAYBOOK_COUNT
        || baseline_purpose.len() != BASELINE_PURPOSE_PLAYBOOK_COUNT
        || batch3.len() != BATCH3_PLAYBOOK_COUNT
    {
        return Err(PlaybookLoadError {
            issues: vec![PlaybookValidationIssue::document(format!(
                "embedded playbook source count mismatch: original {}, catalog {}, baseline/purpose {}, batch3 {}",
                original.len(),
                catalog.len(),
                baseline_purpose.len(),
                batch3.len()
            ))],
        });
    }
    let mut cards = original.cards;
    cards.extend(catalog.cards);
    cards.extend(baseline_purpose.cards);
    cards.extend(batch3.cards);
    let set = PlaybookSet::new(cards);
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
    let macos_list_errors = macos_note_list_validation_errors(&set);
    if !macos_list_errors.is_empty() {
        return Err(PlaybookLoadError {
            issues: macos_list_errors
                .into_iter()
                .map(PlaybookValidationIssue::document)
                .collect(),
        });
    }
    Ok(set)
}

fn validate_document(document: RawPlaybookDocument) -> Result<PlaybookSet, PlaybookLoadError> {
    let mut issues = Vec::new();
    let schema_version = document.schema_version;
    match schema_version {
        Some(version) if (MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION..=PLAYBOOK_SCHEMA_VERSION).contains(&version) => {}
        Some(version) => issues.push(PlaybookValidationIssue::document(format!(
            "unsupported schema_version {version}; supported versions are {MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION} and {PLAYBOOK_SCHEMA_VERSION}"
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

        validate_schema_v2_field_versions(&mut issues, index, &card_id, schema_version, &raw);
        validate_confidence_rule_shape(&mut issues, index, &card_id, raw.confidence_rule.as_ref());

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
        let confidence_rule = raw
            .confidence_rule
            .as_ref()
            .map_or_else(BTreeMap::new, |rules| {
                rules
                    .iter()
                    .map(|(fact, rule)| {
                        (
                            fact.clone(),
                            PlaybookConfidenceFactRule {
                                group: rule
                                    .group
                                    .as_deref()
                                    .and_then(parse_evidence_group)
                                    .unwrap_or(PlaybookEvidenceGroup::Identity),
                                strength: rule
                                    .strength
                                    .as_deref()
                                    .and_then(parse_evidence_strength)
                                    .unwrap_or(PlaybookEvidenceStrength::Weak),
                            },
                        )
                    })
                    .collect()
            });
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
            schema_version: schema_version.unwrap_or(MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION),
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
            evidence: raw.evidence.clone().unwrap_or_default(),
            confidence_rule,
            related: raw.related.clone().unwrap_or_default(),
            false_positive: raw.false_positive.clone(),
            suggest: raw.suggest.clone().unwrap_or_default(),
        };
        validate_vars(&mut issues, index, &card);
        validate_adjust(&mut issues, index, &card);
        validate_evidence(&mut issues, index, &card);
        validate_confidence_references(&mut issues, index, &card);
        validate_related_shape(&mut issues, index, &card);
        validate_false_positive(&mut issues, index, &card);
        validate_suggest(&mut issues, index, &card);
        validate_variable_use(&mut issues, index, &card);
        validate_negation_consistency(&mut issues, index, &card);
        validate_forbidden_words(&mut issues, index, &card);
        cards.push(card);
    }

    validate_related_references(&mut issues, &cards, &seen_ids);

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

fn parse_evidence_group(value: &str) -> Option<PlaybookEvidenceGroup> {
    match value {
        "identity" => Some(PlaybookEvidenceGroup::Identity),
        "destination" => Some(PlaybookEvidenceGroup::Destination),
        "behaviour" => Some(PlaybookEvidenceGroup::Behaviour),
        "protocol" => Some(PlaybookEvidenceGroup::Protocol),
        _ => None,
    }
}

fn parse_evidence_strength(value: &str) -> Option<PlaybookEvidenceStrength> {
    match value {
        "strong" => Some(PlaybookEvidenceStrength::Strong),
        "weak" => Some(PlaybookEvidenceStrength::Weak),
        _ => None,
    }
}

fn validate_schema_v2_field_versions(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card_id: &Option<String>,
    schema_version: Option<u32>,
    raw: &RawPlaybookCard,
) {
    if schema_version == Some(MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION) {
        for (field, present) in [
            ("evidence", raw.evidence.is_some()),
            ("confidence_rule", raw.confidence_rule.is_some()),
            ("related", raw.related.is_some()),
            ("false_positive", raw.false_positive.is_some()),
            ("suggest", raw.suggest.is_some()),
        ] {
            if present {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("{field} requires schema_version {PLAYBOOK_SCHEMA_VERSION}"),
                ));
            }
        }
    }
    for (field, empty) in [
        (
            "evidence",
            raw.evidence
                .as_ref()
                .is_some_and(|values| values.is_empty()),
        ),
        (
            "confidence_rule",
            raw.confidence_rule
                .as_ref()
                .is_some_and(|rules| rules.is_empty()),
        ),
        (
            "related",
            raw.related.as_ref().is_some_and(|values| values.is_empty()),
        ),
        (
            "suggest",
            raw.suggest.as_ref().is_some_and(|values| values.is_empty()),
        ),
    ] {
        if empty {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                format!("{field} must not be empty when present"),
            ));
        }
    }
}

fn validate_confidence_rule_shape(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card_id: &Option<String>,
    rules: Option<&BTreeMap<String, RawPlaybookConfidenceFactRule>>,
) {
    let Some(rules) = rules else {
        return;
    };
    if rules.len() > MAX_CARD_CONFIDENCE_FACT_RULES {
        issues.push(PlaybookValidationIssue::card(
            index,
            card_id.clone(),
            format!("confidence_rule has more than {MAX_CARD_CONFIDENCE_FACT_RULES} fact rules"),
        ));
    }
    for (fact, rule) in rules {
        if let Err(error) = validate_lower_key(fact, "confidence fact id", 128) {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                format!("invalid confidence fact id {fact:?}: {error}"),
            ));
        }
        let group = rule.group.as_deref();
        if group.is_none_or(|value| value.is_empty()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                format!("missing confidence_rule group for fact {fact}"),
            ));
        } else {
            let value = group.unwrap_or_default();
            if parse_evidence_group(value).is_none() {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("invalid confidence_rule group {value:?} for fact {fact}"),
                ));
            }
        }
        let strength = rule.strength.as_deref();
        if strength.is_none_or(|value| value.is_empty()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                card_id.clone(),
                format!("missing confidence_rule strength for fact {fact}"),
            ));
        } else {
            let value = strength.unwrap_or_default();
            if parse_evidence_strength(value).is_none() {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    card_id.clone(),
                    format!("invalid confidence_rule strength {value:?} for fact {fact}"),
                ));
            }
        }
    }
}

fn validate_evidence(issues: &mut Vec<PlaybookValidationIssue>, index: usize, card: &PlaybookCard) {
    if card.evidence.len() > MAX_CARD_EVIDENCE_FACT_IDS {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            format!("evidence has more than {MAX_CARD_EVIDENCE_FACT_IDS} fact ids"),
        ));
    }
    let mut seen = BTreeSet::new();
    for fact in &card.evidence {
        if let Err(error) = validate_lower_key(fact, "evidence fact id", 128) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("invalid evidence fact id {fact:?}: {error}"),
            ));
        }
        if !seen.insert(fact.as_str()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("duplicate evidence fact id {fact}"),
            ));
        }
    }
}

fn validate_confidence_references(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    for fact in card.confidence_rule.keys() {
        if !card.evidence.iter().any(|evidence| evidence == fact) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("confidence_rule fact id {fact} is not listed in evidence"),
            ));
        }
    }
}

fn validate_related_shape(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    if card.related.len() > MAX_CARD_RELATED_IDS {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            format!("related has more than {MAX_CARD_RELATED_IDS} card ids"),
        ));
    }
    let mut seen = BTreeSet::new();
    for related in &card.related {
        if let Err(error) = validate_card_id(related, "related card id", 64) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("invalid related card id {related:?}: {error}"),
            ));
        }
        if related == &card.id {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                "related card id must not reference the card itself",
            ));
        }
        if !seen.insert(related.as_str()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("duplicate related card id {related}"),
            ));
        }
    }
}

fn validate_related_references(
    issues: &mut Vec<PlaybookValidationIssue>,
    cards: &[PlaybookCard],
    seen_ids: &BTreeMap<String, usize>,
) {
    for (index, card) in cards.iter().enumerate() {
        for related in &card.related {
            if validate_card_id(related, "related card id", 64).is_ok()
                && !seen_ids.contains_key(related)
            {
                issues.push(PlaybookValidationIssue::card(
                    index,
                    Some(card.id.clone()),
                    format!("related card id {related} does not exist"),
                ));
            }
        }
    }
}

fn validate_false_positive(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    let Some(false_positive) = card.false_positive.as_deref() else {
        return;
    };
    if false_positive.trim().is_empty() {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            "false_positive must not be empty when present",
        ));
        return;
    }
    if word_count(false_positive) > MAX_CARD_TEXT_WORDS {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            format!("false_positive is over the {MAX_CARD_TEXT_WORDS}-word limit"),
        ));
    }
    if !is_single_sentence(false_positive) {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            "false_positive must be one sentence",
        ));
    }
}

fn is_single_sentence(text: &str) -> bool {
    let terminal_count = text
        .chars()
        .filter(|character| matches!(character, '.' | '!' | '?'))
        .count();
    terminal_count == 1
        && text
            .trim_end()
            .chars()
            .last()
            .is_some_and(|character| matches!(character, '.' | '!' | '?'))
}

fn validate_suggest(issues: &mut Vec<PlaybookValidationIssue>, index: usize, card: &PlaybookCard) {
    if card.suggest.len() > MAX_CARD_SUGGESTED_OPTION_IDS {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            format!("suggest has more than {MAX_CARD_SUGGESTED_OPTION_IDS} option ids"),
        ));
    }
    let mut available: BTreeSet<&str> = card
        .adjust
        .iter()
        .flat_map(|adjust| adjust.actions.iter().map(String::as_str))
        .collect();
    available.insert(SUGGESTED_OPTION_KEEP_WATCHING);
    available.insert(SUGGESTED_OPTION_MUTE_APP);
    let mut seen = BTreeSet::new();
    for option in &card.suggest {
        if let Err(error) = validate_lower_key(option, "suggested option id", 96) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("invalid suggested option id {option:?}: {error}"),
            ));
        }
        if !seen.insert(option.as_str()) {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!("duplicate suggested option id {option}"),
            ));
        }
        if validate_lower_key(option, "suggested option id", 96).is_ok()
            && !available.contains(option.as_str())
        {
            issues.push(PlaybookValidationIssue::card(
                index,
                Some(card.id.clone()),
                format!(
                    "suggested option id {option} is not an adjust action, {SUGGESTED_OPTION_KEEP_WATCHING}, or {SUGGESTED_OPTION_MUTE_APP}"
                ),
            ));
        }
    }
}

fn validate_forbidden_words(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
) {
    validate_forbidden_text(issues, index, card, "title", &card.title);
    validate_forbidden_text(issues, index, card, "fires_when", &card.fires_when);
    validate_forbidden_text(issues, index, card, "not_when", &card.not_when);
    validate_forbidden_text(issues, index, card, "meaning", &card.meaning);
    validate_forbidden_text(issues, index, card, "why", &card.why);
    validate_forbidden_text(issues, index, card, "if_allowed", &card.if_allowed);
    validate_forbidden_text(issues, index, card, "if_blocked", &card.if_blocked);
    validate_forbidden_text(issues, index, card, "if_ignored", &card.if_ignored);
    for step in &card.steps {
        validate_forbidden_text(issues, index, card, "steps", step);
    }
    for adjust in &card.adjust {
        validate_forbidden_text(
            issues,
            index,
            card,
            "adjust.instruction",
            &adjust.instruction,
        );
    }
    if let Some(false_positive) = &card.false_positive {
        validate_forbidden_text(issues, index, card, "false_positive", false_positive);
    }
}

fn validate_forbidden_text(
    issues: &mut Vec<PlaybookValidationIssue>,
    index: usize,
    card: &PlaybookCard,
    field: &'static str,
    text: &str,
) {
    let words = lowercase_words(text)
        .into_iter()
        .filter(|word| FORBIDDEN_CARD_WORDS.contains(&word.as_str()))
        .collect::<BTreeSet<_>>();
    if words.is_empty() || is_legacy_approved_forbidden_text(&card.id, field, text) {
        return;
    }
    for word in words {
        issues.push(PlaybookValidationIssue::card(
            index,
            Some(card.id.clone()),
            format!("{field} uses forbidden word {word} in new or changed text"),
        ));
    }
}

fn is_legacy_approved_forbidden_text(card_id: &str, field: &str, text: &str) -> bool {
    let digest = snm_core::hex_lower(Sha256::digest(text.as_bytes()));
    LEGACY_APPROVED_FORBIDDEN_TEXT_SHA256
        .iter()
        .any(|entry| entry.0 == card_id && entry.1 == field && entry.2 == digest.as_str())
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

fn allowed_adjust_actions(target: &str) -> Option<&'static [&'static str]> {
    match target {
        "adblock_allow_list" => Some(&[
            "add_allow_entry",
            "edit_allow_entry",
            "review_conflict",
            "review_or_allow",
        ]),
        "adblock_custom_block_list" => Some(&["add_block_entry", "edit_entry"]),
        "adblock_list_settings" => Some(&[
            "edit_address",
            "edit_list",
            "edit_updates",
            "enable_list",
            "review_attribution",
            "review_blocked_domains",
            "review_complete_lists",
            "review_filtering_balance",
            "review_list_bounds",
            "update_now",
            "update_or_disable",
        ]),
        "app_details" => Some(&["inspect_connections"]),
        "assistant_settings" => Some(&[
            "edit_assistant_group",
            "edit_sensitivity",
            "mute_application",
        ]),
        "dns_bypass_settings" => Some(&[
            "edit_doh_option",
            "enable_dns_bypass_protection",
            "review_activation",
        ]),
        "encrypted_dns_settings" => Some(&[
            "enable_encrypted_dns",
            "review_activation",
            "review_error",
            "review_failures",
        ]),
        "firewall_control_settings" => Some(&[
            "edit_failure_mode",
            "edit_forwarding_policy",
            "enable_firewall",
            "review_forwarding_capacity",
            "review_forwarding_evidence",
            "review_history_capacity",
            "review_status",
            "review_threat_hit",
            "review_threat_hits",
            "review_threat_sources",
            "review_threat_status",
            "review_warning",
        ]),
        "firewall_default_policy_settings" => Some(&["edit_default_policy"]),
        "firewall_rule_editor" => Some(&[
            "compare",
            "create_block_rule",
            "create_inbound_block_rule",
            "delete",
            "disable",
            "edit_interface",
            "edit_path",
            "edit_ports",
            "edit_rule",
            "edit_scope",
            "edit_source",
            "focus_note",
            "focus_ports",
            "review_evidence",
            "review_group",
            "show_priority_controls",
        ]),
        "firewall_rule_group_assignment" => Some(&[
            "assign_groups",
            "focus_note",
            "review_group",
            "review_rule_list",
        ]),
        "firewall_rule_list_expired" => Some(&["review_expired_rules"]),
        "firewall_service_status_settings" => Some(&["open_service_status", "review_error"]),
        "forwarded_device_rule_editor" => Some(&[
            "compare",
            "create_device_rule",
            "delete",
            "disable",
            "edit_identity",
            "edit_scope",
            "focus_note",
            "quarantine_device",
        ]),
        "network_device_details" => Some(&[
            "compare_devices",
            "create_device_rule",
            "edit_kind",
            "edit_label",
            "name_device",
            "restrict_device",
            "review_addresses",
            "review_identity",
            "review_service",
            "review_services",
        ]),
        "network_graph_highlight_devices" => Some(&[
            "highlight_devices",
            "review_gateways",
            "review_inventory_capacity",
            "review_topology",
        ]),
        "resolver_settings" => Some(&[
            "choose_resolver",
            "edit_query_logging",
            "edit_upstreams",
            "resume_filtering",
            "review_error",
            "review_log_capacity",
            "review_resolver_status",
            "review_upstream_errors",
        ]),
        "scorecard_details" => Some(&[
            "open_details",
            "open_rule_editor",
            "review_complete_list",
            "review_missing_checks",
            "review_scorecard",
        ]),
        "tls_inspection_exclusions" => Some(&["add_exclusion"]),
        "tls_inspection_settings" => Some(&[
            "edit_scope_ports",
            "open_certificate_status",
            "recreate_ca",
            "renew_ca",
            "review_availability",
            "review_error",
            "review_flow_bounds",
            "review_proxy_status",
            "review_scope_capacity",
            "review_scope_overlap",
        ]),
        _ => None,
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
        if let Some(allowed_actions) = allowed_adjust_actions(&adjust.target) {
            for action in &adjust.actions {
                if !allowed_actions.contains(&action.as_str()) {
                    issues.push(PlaybookValidationIssue::card(
                        index,
                        Some(card.id.clone()),
                        format!(
                            "unknown action {action} for adjust target {} in entry {}",
                            adjust.target,
                            adjust_index + 1
                        ),
                    ));
                }
            }
        }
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
    if let Some(false_positive) = &card.false_positive {
        texts.push(false_positive.as_str());
    }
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

/// Styled-markdown companions of the displayed rendered card text fields.
/// Every markdown string renders exactly the same visible text as its plain
/// counterpart: static approved template prose is escaped and then decorated
/// with `glossary:` links at display time through the approved term table,
/// while substituted fact values are only escaped so they can never inject
/// markup, links, or fake glossary decoration. These strings never feed the
/// golden renders, signatures, or any persisted bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenderedCardStyledText {
    pub meaning: String,
    pub why: String,
    pub if_allowed: String,
    pub if_blocked: String,
    pub if_ignored: String,
    pub steps: Vec<String>,
    pub adjust_instructions: Vec<String>,
    /// Ordered unique glossary term ids linked anywhere in the fields above.
    pub term_ids: Vec<String>,
}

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
    pub evidence: Vec<String>,
    pub confidence_rule: BTreeMap<String, PlaybookConfidenceFactRule>,
    pub related: Vec<String>,
    pub false_positive: Option<String>,
    pub suggest: Vec<String>,
    #[serde(skip)]
    pub styled: RenderedCardStyledText,
}

fn fact_text_present(facts: &FactMap, key: &str) -> bool {
    facts.iter().any(|(fact_key, value)| {
        fact_key.as_str() == key && !fact_value_text(value).trim().is_empty()
    })
}

fn carries_program_scope_into_firewall_rule_editor(adjust: &PlaybookAdjust) -> bool {
    adjust.target == "firewall_rule_editor" && adjust.prefill_keys.iter().any(|key| key == "app")
}

fn platform_adjusted_playbook_adjust(
    adjust: PlaybookAdjust,
    facts: &FactMap,
    platform: PlaybookPlatform,
) -> PlaybookAdjust {
    if !platform.is_macos() || !carries_program_scope_into_firewall_rule_editor(&adjust) {
        return adjust;
    }
    let known_destination_key = if fact_text_present(facts, "destination") {
        Some("destination")
    } else if fact_text_present(facts, "ip") {
        Some("ip")
    } else {
        None
    };
    let creates_rule_draft = adjust.actions.iter().any(|action| {
        matches!(
            action.as_str(),
            "create_block_rule" | "create_inbound_block_rule"
        )
    });
    let mut adjusted = adjust;
    adjusted.prefill_keys.retain(|key| key != "app");
    if let Some(key) = known_destination_key
        && !adjusted
            .prefill_keys
            .iter()
            .any(|candidate| candidate == key)
    {
        adjusted.prefill_keys.insert(0, key.to_string());
    }
    if creates_rule_draft && known_destination_key.is_none() {
        adjusted.prefill_keys.clear();
        adjusted.actions.clear();
    }
    adjusted
}

pub fn render_playbook_card(
    card: &PlaybookCard,
    facts: &FactMap,
    platform: PlaybookPlatform,
) -> Result<RenderedPlaybookCard, PlaybookRenderError> {
    let Some(consequence_labels) = card.consequence_labels() else {
        return Err(PlaybookRenderError::UnknownCardGroup(card.id.clone()));
    };
    let mut missing = BTreeSet::new();
    let mut malformed = false;
    let glossary = super::glossary::embedded_glossary().ok();
    let mut styled_ids = Vec::<String>::new();
    let title = render_template(&card.title, facts, &mut missing, &mut malformed);
    let fires_when = render_template(&card.fires_when, facts, &mut missing, &mut malformed);
    let not_when = render_template(&card.not_when, facts, &mut missing, &mut malformed);
    let meaning_g =
        render_template_with_glossary(&card.meaning, facts, glossary, &mut missing, &mut malformed);
    let why_g =
        render_template_with_glossary(&card.why, facts, glossary, &mut missing, &mut malformed);
    let if_allowed_g = render_template_with_glossary(
        &card.if_allowed,
        facts,
        glossary,
        &mut missing,
        &mut malformed,
    );
    let if_blocked_g = render_template_with_glossary(
        &card.if_blocked,
        facts,
        glossary,
        &mut missing,
        &mut malformed,
    );
    let if_ignored_g = render_template_with_glossary(
        &card.if_ignored,
        facts,
        glossary,
        &mut missing,
        &mut malformed,
    );
    let steps_g = card
        .steps
        .iter()
        .map(|step| {
            render_template_with_glossary(step, facts, glossary, &mut missing, &mut malformed)
        })
        .collect::<Vec<_>>();
    let adjust_instructions_g = card
        .adjust
        .iter()
        .map(|adjust| {
            render_template_with_glossary(
                &adjust.instruction,
                facts,
                glossary,
                &mut missing,
                &mut malformed,
            )
        })
        .collect::<Vec<_>>();
    let adjust = card
        .adjust
        .iter()
        .zip(adjust_instructions_g.iter())
        .map(|(adjust, instruction)| {
            platform_adjusted_playbook_adjust(
                PlaybookAdjust {
                    target: adjust.target.clone(),
                    prefill_keys: adjust.prefill_keys.clone(),
                    actions: adjust.actions.clone(),
                    instruction: instruction.plain.clone(),
                },
                facts,
                platform,
            )
        })
        .collect::<Vec<_>>();
    let false_positive = card
        .false_positive
        .as_ref()
        .map(|text| render_template(text, facts, &mut missing, &mut malformed));
    if malformed {
        return Err(PlaybookRenderError::MalformedTemplate);
    }
    if !missing.is_empty() {
        return Err(PlaybookRenderError::MissingVariables(
            missing.into_iter().collect(),
        ));
    }
    merge_glossary_term_ids(&mut styled_ids, &meaning_g.term_ids);
    merge_glossary_term_ids(&mut styled_ids, &why_g.term_ids);
    merge_glossary_term_ids(&mut styled_ids, &if_allowed_g.term_ids);
    merge_glossary_term_ids(&mut styled_ids, &if_blocked_g.term_ids);
    merge_glossary_term_ids(&mut styled_ids, &if_ignored_g.term_ids);
    for step in &steps_g {
        merge_glossary_term_ids(&mut styled_ids, &step.term_ids);
    }
    for instruction in &adjust_instructions_g {
        merge_glossary_term_ids(&mut styled_ids, &instruction.term_ids);
    }
    let mut if_blocked_plain = if_blocked_g.plain;
    let mut if_blocked_markdown = if_blocked_g.markdown;
    if platform.is_macos() && macos_no_program_rules_note_flagged(&card.id) {
        let note = macos_no_program_rules_note();
        if_blocked_plain.push('\n');
        if_blocked_plain.push_str(note);
        if_blocked_markdown.push('\n');
        if_blocked_markdown.push_str(&markdown_escape_plain(note));
    }
    let styled = RenderedCardStyledText {
        meaning: meaning_g.markdown,
        why: why_g.markdown,
        if_allowed: if_allowed_g.markdown,
        if_blocked: if_blocked_markdown,
        if_ignored: if_ignored_g.markdown,
        steps: steps_g.iter().map(|step| step.markdown.clone()).collect(),
        adjust_instructions: adjust_instructions_g
            .iter()
            .map(|instruction| instruction.markdown.clone())
            .collect(),
        term_ids: styled_ids,
    };
    Ok(RenderedPlaybookCard {
        id: card.id.clone(),
        title,
        severity_hint: card.severity_hint,
        fires_when,
        not_when,
        meaning: meaning_g.plain,
        why: why_g.plain,
        consequence_labels,
        if_allowed: if_allowed_g.plain,
        if_blocked: if_blocked_plain,
        if_ignored: if_ignored_g.plain,
        steps: steps_g.iter().map(|step| step.plain.clone()).collect(),
        adjust,
        evidence: card.evidence.clone(),
        confidence_rule: card.confidence_rule.clone(),
        related: card.related.clone(),
        false_positive,
        suggest: card.suggest.clone(),
        styled,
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
    if !rendered.evidence.is_empty() {
        let _ = writeln!(output, "evidence: {}", rendered.evidence.join(","));
    }
    for (fact, rule) in &rendered.confidence_rule {
        let _ = writeln!(
            output,
            "confidence_rule {fact}: {} {}",
            evidence_group_text(rule.group),
            evidence_strength_text(rule.strength)
        );
    }
    if !rendered.related.is_empty() {
        let _ = writeln!(output, "related: {}", rendered.related.join(","));
    }
    if let Some(false_positive) = &rendered.false_positive {
        let _ = writeln!(output, "false_positive: {false_positive}");
    }
    if !rendered.suggest.is_empty() {
        let _ = writeln!(output, "suggest: {}", rendered.suggest.join(","));
    }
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

fn evidence_group_text(group: PlaybookEvidenceGroup) -> &'static str {
    match group {
        PlaybookEvidenceGroup::Identity => "identity",
        PlaybookEvidenceGroup::Destination => "destination",
        PlaybookEvidenceGroup::Behaviour => "behaviour",
        PlaybookEvidenceGroup::Protocol => "protocol",
    }
}

fn evidence_strength_text(strength: PlaybookEvidenceStrength) -> &'static str {
    match strength {
        PlaybookEvidenceStrength::Strong => "strong",
        PlaybookEvidenceStrength::Weak => "weak",
    }
}

fn severity_text(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
    }
}

/// Plain-text-only template rendering for card fields that are never shown
/// through the styled glossary path. Substitution semantics are exactly the
/// shared [`render_template_with_glossary`] behavior with no glossary table,
/// so approved card bytes cannot diverge between the two paths.
fn render_template(
    template: &str,
    facts: &FactMap,
    missing: &mut BTreeSet<String>,
    malformed: &mut bool,
) -> String {
    render_template_with_glossary(template, facts, None, missing, malformed).plain
}

#[cfg(test)]
#[path = "../../../../../tests/unit/snm-app/assistant/playbooks.rs"]
mod tests;
