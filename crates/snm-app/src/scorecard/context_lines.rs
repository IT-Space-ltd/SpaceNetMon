use crate::assistant::host_matches_exact_or_dot_boundary;
use crate::catalog_install::{path_is_lexically_concrete_for_os, path_within_install_folder};

use super::ui_glue::ScoredItem;

pub const CONTEXT_SECTION_TITLE: &str = "Context (not scored)";
pub const CONTEXT_LINES_NOTE: &str = "Information only. These lines do not change the score.";

const EXPECTED_DESTINATIONS_ID: &str = "expected_destinations";
const EXPECTED_DESTINATIONS_LABEL: &str = "Expected destinations";
const EXPECTED_DESTINATIONS_ON_TEMPLATE: &str = "On the expected list for {entry}";
const EXPECTED_DESTINATIONS_OFF_TEMPLATE: &str = "Not on the expected list for {entry}";
const DESTINATION_PURPOSE_ID: &str = "destination_purpose";
const DESTINATION_PURPOSE_LABEL: &str = "Destination purpose";
const PROGRAM_TYPE_ID: &str = "program_type";
const PROGRAM_TYPE_LABEL: &str = "Program type";
const PROGRAM_TYPE_DUAL_USE: &str = "Dual-use tool";
const PROGRAM_TYPE_REMOTE_ACCESS: &str = "Remote access program";
const PROGRAM_TYPE_SECURITY: &str = "Security program";
const INSTALL_FOLDER_ID: &str = "install_folder";
const INSTALL_FOLDER_LABEL: &str = "Install folder";
const INSTALL_FOLDER_USUAL_TEMPLATE: &str = "Usual folder for {entry}";
const INSTALL_FOLDER_UNUSUAL_TEMPLATE: &str = "Not a usual folder for {entry}";
const PROGRAM_FILE_ID: &str = "program_file";
const PROGRAM_FILE_LABEL: &str = "Program file";
const PROGRAM_FILE_UNCHANGED: &str = "Unchanged since last seen";
const PROGRAM_FILE_CHANGED: &str = "Changed since last seen";
const LIST_SEPARATOR: &str = ", ";

/// Maximum number of zero-point context lines the details panel renders. The
/// five SX01 catalog/program lines plus the four currently available SX08
/// sharing/history/traffic/owner lines are the complete set. The owner-specified
/// connection-open line is deliberately not represented: the collector has no
/// exact connection-start/K01 fact, so that line must stay hidden rather than
/// being derived from first socket-table observation time.
pub const MAX_CONTEXT_LINES: usize = 9;

pub const SHARING_LABEL_KEY: &str = "scorecard.context.sharing.label";
pub const SHARING_VALUE_KEY: &str = "scorecard.context.sharing.value";
pub const SHARING_VALUE_ONE_KEY: &str = "scorecard.context.sharing.value.one";
pub const DAYS_SEEN_LABEL_KEY: &str = "scorecard.context.days_seen.label";
pub const DAYS_SEEN_VALUE_KEY: &str = "scorecard.context.days_seen.value";
pub const DAYS_SEEN_VALUE_ONE_KEY: &str = "scorecard.context.days_seen.value.one";
pub const TRAFFIC_LABEL_KEY: &str = "scorecard.context.traffic.label";
pub const TRAFFIC_VALUE_KEY: &str = "scorecard.context.traffic.value";
pub const OWNER_TYPE_LABEL_KEY: &str = "scorecard.context.owner_type.label";
pub const OWNER_TYPE_HOSTING_KEY: &str = "scorecard.context.owner_type.hosting";
pub const OWNER_TYPE_CLOUD_KEY: &str = "scorecard.context.owner_type.cloud";
pub const OWNER_TYPE_CDN_KEY: &str = "scorecard.context.owner_type.cdn";
pub const OWNER_TYPE_ISP_KEY: &str = "scorecard.context.owner_type.isp";
pub const CONTEXT_HELP_LABEL_KEY: &str = "scorecard.context.help.label";
pub const CONTEXT_HELP_TEXT_KEY: &str = "scorecard.context.help.text";

/// Returns the English text for a stable SX08 context-line string key.
/// Hungarian or another translation can later replace the lookup body without
/// changing the line model, tests, or detail-row plumbing.
pub fn scorecard_context_text(key: &str) -> Option<&'static str> {
    match key {
        SHARING_LABEL_KEY => Some("Shared destination"),
        SHARING_VALUE_KEY => Some("Also used by {n} other applications"),
        SHARING_VALUE_ONE_KEY => Some("Also used by 1 other application"),
        DAYS_SEEN_LABEL_KEY => Some("Application history"),
        DAYS_SEEN_VALUE_KEY => Some("Seen on {n} days"),
        DAYS_SEEN_VALUE_ONE_KEY => Some("Seen on 1 day"),
        TRAFFIC_LABEL_KEY => Some("Traffic in the last 24 hours"),
        TRAFFIC_VALUE_KEY => Some("{received} received, {sent} sent"),
        OWNER_TYPE_LABEL_KEY => Some("Network owner type"),
        OWNER_TYPE_HOSTING_KEY => Some("hosting"),
        OWNER_TYPE_CLOUD_KEY => Some("cloud"),
        OWNER_TYPE_CDN_KEY => Some("CDN"),
        OWNER_TYPE_ISP_KEY => Some("ISP"),
        CONTEXT_HELP_LABEL_KEY => Some("Context and score explanations"),
        CONTEXT_HELP_TEXT_KEY => Some(
            "Context lines are information only and do not change the score. Connection-open duration is not shown because exact socket creation time is unavailable. Last-24-hour traffic appears only when capture attribution is complete and minute data can exactly delimit the window; otherwise it is hidden. What would change this score uses the point contributions recorded by the scoring engine and never changes scoring.",
        ),
        _ => None,
    }
}

fn keyed_text(key: &'static str) -> &'static str {
    scorecard_context_text(key).expect("registered SX08 scorecard context string key")
}

const SHARED_DESTINATION_ID: &str = "shared_destination";
const DAYS_SEEN_ID: &str = "days_seen";
const TRAFFIC_ID: &str = "traffic_24h";
const NETWORK_OWNER_TYPE_ID: &str = "network_owner_type";

/// Network-owner type keyword classification for the zero-point owner line.
/// The match is intentionally limited to exact whole-word ASCII keyword
/// tokens in the offline ASN/owner name; anything else stays unknown and the
/// line is hidden rather than guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkOwnerType {
    Hosting,
    Cloud,
    Cdn,
    Isp,
}

impl NetworkOwnerType {
    fn label_key(self) -> &'static str {
        match self {
            Self::Hosting => OWNER_TYPE_HOSTING_KEY,
            Self::Cloud => OWNER_TYPE_CLOUD_KEY,
            Self::Cdn => OWNER_TYPE_CDN_KEY,
            Self::Isp => OWNER_TYPE_ISP_KEY,
        }
    }

    pub fn label(self) -> &'static str {
        keyed_text(self.label_key())
    }

    fn keyword(self) -> &'static str {
        match self {
            Self::Hosting => "hosting",
            Self::Cloud => "cloud",
            Self::Cdn => "cdn",
            Self::Isp => "isp",
        }
    }
}

/// Classify an ASN/owner organisation string by exact whole-word ASCII
/// keyword tokens only. The first exact keyword token in the name decides;
/// concatenated names such as `Cloudflare` or `Hostinger` never match because
/// the keyword is not a separate word, and names without an exact keyword
/// return `None` so the line stays hidden.
pub fn network_owner_type_fact(owner: &str) -> Option<NetworkOwnerType> {
    for token in owner
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
    {
        let lowercase = token.to_ascii_lowercase();
        for owner_type in [
            NetworkOwnerType::Hosting,
            NetworkOwnerType::Cloud,
            NetworkOwnerType::Cdn,
            NetworkOwnerType::Isp,
        ] {
            if lowercase == owner_type.keyword() {
                return Some(owner_type);
            }
        }
    }
    None
}

const DESTINATION_PURPOSE_LABELS: &[(&str, &str)] = &[
    ("update", "Update service"),
    ("telemetry", "Telemetry service"),
    ("crash-report", "Crash-report service"),
    ("ads", "Advertising service"),
    ("cdn", "Content delivery network"),
    ("cloud-api", "Cloud service"),
    ("auth", "Sign-in service"),
    ("ocsp-crl", "Certificate-check service"),
    ("time-sync", "Time service"),
    ("captive-portal", "Network sign-in check"),
    ("push", "Push-notification service"),
    ("package-registry", "Software package service"),
    ("dns-resolver", "DNS resolver service"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextLine {
    pub id: &'static str,
    pub label: &'static str,
    pub value: String,
}

/// Display-only facts derived after scoring. These values deliberately use a
/// separate type instead of `ItemContext`: they are presentation evidence only
/// and must never become factor, preference, weight, firewall, automatic-rule,
/// or default-decision input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextFacts {
    /// Whether the destination matches the catalog entry's expected-domain
    /// list. `None` means the entry has no usable list, so the line is omitted.
    pub expected_destination: Option<bool>,
    /// Raw schema-controlled domain-purpose ids for the destination, in stable
    /// catalog order. Unknown future ids are ignored by the display mapping.
    pub destination_purposes: Vec<String>,
    /// Display-only catalog program-type facts copied after scoring. Keeping
    /// all three kinds here makes line visibility depend on the explicitly
    /// derived post-scoring fact set rather than implicit scoring state.
    pub dual_use: bool,
    pub remote_access: bool,
    pub security_program: bool,
    /// Whether the observed executable is inside a concrete usual install
    /// folder. `None` means the available catalog/path evidence cannot prove
    /// either direction (including unresolved install-location hints).
    pub install_folder_usual: Option<bool>,
    /// Whether the newest event-driven metadata comparison for the exact
    /// observed executable proved a change. `None` means no usable comparison
    /// exists; it is never inferred from a different executable path.
    pub program_file_changed: Option<bool>,
    /// Number of distinct other application keys sharing this item's
    /// destination within the same scoring run. Computed only after scoring
    /// from the already-built item set; it is never a scoring input.
    pub other_apps_same_destination: Option<usize>,
    /// Distinct days this application was seen with network use, taken from
    /// the Store B network-history row when one exists and otherwise from the
    /// scorecard baseline's observed-day count. `None` hides the line.
    pub days_seen: Option<u64>,
    /// Exact 24-hour received/sent byte totals summed from capture minute
    /// buckets after applying the current read-time cutoff for the item's
    /// connection keys. `None` means capture attribution is incomplete or the
    /// minute buckets cannot delimit the exact window, so the line is hidden
    /// rather than estimated.
    pub traffic_24h: Option<(u64, u64)>,
}

fn destination_purpose_label(purpose: &str) -> Option<&'static str> {
    DESTINATION_PURPOSE_LABELS
        .iter()
        .find_map(|(id, label)| (*id == purpose).then_some(*label))
}

pub(crate) fn expected_destination_fact(
    host_key: &str,
    expected_suffixes: &[String],
) -> Option<bool> {
    let mut has_list = false;
    let mut matched = false;
    for suffix in expected_suffixes {
        if suffix.trim().is_empty() {
            continue;
        }
        has_list = true;
        matched |= host_matches_exact_or_dot_boundary(host_key, suffix);
    }
    has_list.then_some(matched)
}

pub(crate) fn install_folder_fact(
    exe_path: &str,
    install_folders: &[String],
    current_os_hint_count: usize,
    unresolved_hint_count: usize,
    os: &str,
) -> Option<bool> {
    if current_os_hint_count == 0 || !path_is_lexically_concrete_for_os(exe_path, os) {
        return None;
    }
    if install_folders
        .iter()
        .any(|folder| path_within_install_folder(exe_path, folder, os))
    {
        return Some(true);
    }
    if unresolved_hint_count > 0 || install_folders.is_empty() {
        return None;
    }
    Some(false)
}

pub(crate) fn program_file_changed_fact(
    item_exe_path: &str,
    baseline_exe_path: &str,
    file_observed: Option<i64>,
    file_change_detected: Option<i64>,
    file_stamp_known: bool,
) -> Option<bool> {
    let item_exe_path = item_exe_path.trim();
    if item_exe_path.is_empty() || baseline_exe_path.trim() != item_exe_path || !file_stamp_known {
        return None;
    }
    match (file_observed, file_change_detected) {
        (Some(observed), Some(detected)) if observed == detected => Some(true),
        (Some(observed), Some(detected)) if observed > detected => Some(false),
        (Some(_), None) => Some(false),
        _ => None,
    }
}

/// Build the owner-approved zero-point context lines in their fixed order.
/// Unknown facts are omitted. The ten line kinds are the complete set, so the
/// returned vector can never exceed the details-panel limit.
pub fn context_lines(item: &ScoredItem, facts: &ContextFacts) -> Vec<ContextLine> {
    let mut lines = Vec::with_capacity(MAX_CONTEXT_LINES);
    let entry = item.catalog_entry_name.trim();
    if let Some(expected) = facts.expected_destination
        && !entry.is_empty()
    {
        lines.push(ContextLine {
            id: EXPECTED_DESTINATIONS_ID,
            label: EXPECTED_DESTINATIONS_LABEL,
            value: if expected {
                EXPECTED_DESTINATIONS_ON_TEMPLATE.replace("{entry}", entry)
            } else {
                EXPECTED_DESTINATIONS_OFF_TEMPLATE.replace("{entry}", entry)
            },
        });
    }

    let mut purpose_labels = Vec::new();
    for &(purpose, _) in DESTINATION_PURPOSE_LABELS {
        if facts
            .destination_purposes
            .iter()
            .any(|candidate| candidate == purpose)
            && let Some(label) = destination_purpose_label(purpose)
        {
            purpose_labels.push(label);
        }
    }
    if !purpose_labels.is_empty() {
        lines.push(ContextLine {
            id: DESTINATION_PURPOSE_ID,
            label: DESTINATION_PURPOSE_LABEL,
            value: purpose_labels.join(LIST_SEPARATOR),
        });
    }

    let mut program_types = Vec::new();
    if facts.dual_use {
        program_types.push(PROGRAM_TYPE_DUAL_USE);
    }
    if facts.remote_access {
        program_types.push(PROGRAM_TYPE_REMOTE_ACCESS);
    }
    if facts.security_program {
        program_types.push(PROGRAM_TYPE_SECURITY);
    }
    if !program_types.is_empty() {
        lines.push(ContextLine {
            id: PROGRAM_TYPE_ID,
            label: PROGRAM_TYPE_LABEL,
            value: program_types.join(LIST_SEPARATOR),
        });
    }

    if let Some(usual) = facts.install_folder_usual
        && !entry.is_empty()
    {
        lines.push(ContextLine {
            id: INSTALL_FOLDER_ID,
            label: INSTALL_FOLDER_LABEL,
            value: if usual {
                INSTALL_FOLDER_USUAL_TEMPLATE.replace("{entry}", entry)
            } else {
                INSTALL_FOLDER_UNUSUAL_TEMPLATE.replace("{entry}", entry)
            },
        });
    }

    if let Some(changed) = facts.program_file_changed {
        lines.push(ContextLine {
            id: PROGRAM_FILE_ID,
            label: PROGRAM_FILE_LABEL,
            value: if changed {
                PROGRAM_FILE_CHANGED.to_string()
            } else {
                PROGRAM_FILE_UNCHANGED.to_string()
            },
        });
    }

    if let Some(other_apps) = facts.other_apps_same_destination {
        lines.push(ContextLine {
            id: SHARED_DESTINATION_ID,
            label: keyed_text(SHARING_LABEL_KEY),
            value: if other_apps == 1 {
                keyed_text(SHARING_VALUE_ONE_KEY).to_string()
            } else {
                keyed_text(SHARING_VALUE_KEY).replace("{n}", &other_apps.to_string())
            },
        });
    }

    if let Some(days) = facts.days_seen {
        lines.push(ContextLine {
            id: DAYS_SEEN_ID,
            label: keyed_text(DAYS_SEEN_LABEL_KEY),
            value: if days == 1 {
                keyed_text(DAYS_SEEN_VALUE_ONE_KEY).to_string()
            } else {
                keyed_text(DAYS_SEEN_VALUE_KEY).replace("{n}", &days.to_string())
            },
        });
    }

    if let Some((received, sent)) = facts.traffic_24h {
        lines.push(ContextLine {
            id: TRAFFIC_ID,
            label: keyed_text(TRAFFIC_LABEL_KEY),
            value: keyed_text(TRAFFIC_VALUE_KEY)
                .replace("{received}", &super::text::format_bytes(received))
                .replace("{sent}", &super::text::format_bytes(sent)),
        });
    }

    if let Some(owner_type) = network_owner_type_fact(&item.asn) {
        lines.push(ContextLine {
            id: NETWORK_OWNER_TYPE_ID,
            label: keyed_text(OWNER_TYPE_LABEL_KEY),
            value: owner_type.label().to_string(),
        });
    }

    lines.truncate(MAX_CONTEXT_LINES);
    lines
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/context_lines.rs"]
mod tests;
