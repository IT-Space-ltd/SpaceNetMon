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
mod tests {
    use super::*;
    use crate::geo::GeoInfo;
    use crate::models::Connection;
    use crate::scorecard::context::{ItemContext, ObservedPort};
    use crate::scorecard::{PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreResult, score_item};
    use std::collections::BTreeSet;

    fn scored_item() -> ScoredItem {
        ScoredItem {
            item_key: "example|cdn.example.com".into(),
            app_key: "example".into(),
            host_key: "cdn.example.com".into(),
            app_name: "Example".into(),
            exe: "/opt/example/bin/example".into(),
            destination: "cdn.example.com".into(),
            remote_ip: "192.0.2.10".into(),
            proto: "tcp".into(),
            ports: vec![443],
            country: "DE".into(),
            asn: "AS64500 Example".into(),
            service: "https".into(),
            catalog_category: "security".into(),
            catalog_entry_name: "example-entry".into(),
            catalog_expected_domain_suffixes: vec!["example.com".into()],
            catalog_linked_service_domain_suffixes: Default::default(),
            catalog_protected_path: false,
            catalog_file_name_match: true,
            catalog_dual_use: true,
            catalog_install_folders: vec!["/opt/example".into()],
            catalog_location_hint_count: 1,
            catalog_unresolved_location_hint_count: 0,
            catalog_background_class: String::new(),
            catalog_domain_purpose_tags: Vec::new(),
            active_now: false,
            active_leaves_computer: false,
            active_outbound_initiation_observed: false,
            is_local: false,
            first_seen: 10,
            last_seen: 20,
            conn: Connection::default(),
            result: ScoreResult {
                rule_score: 0,
                attention_score: 0,
                band: ScoreBand::Low,
                hits: Vec::new(),
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: String::new(),
            decision: -1,
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; PREFERENCE_FEATURE_COUNT],
            context_facts: ContextFacts::default(),
            history: Vec::new(),
        }
    }

    fn full_facts() -> ContextFacts {
        ContextFacts {
            expected_destination: Some(true),
            destination_purposes: vec!["update".into(), "cdn".into(), "update".into()],
            dual_use: true,
            remote_access: false,
            security_program: true,
            install_folder_usual: Some(false),
            program_file_changed: Some(true),
            other_apps_same_destination: None,
            days_seen: None,
            traffic_24h: None,
        }
    }

    fn sx08_facts() -> ContextFacts {
        ContextFacts {
            other_apps_same_destination: Some(2),
            days_seen: Some(9),
            traffic_24h: Some((2 * 1024 * 1024, 512 * 1024)),
            ..ContextFacts::default()
        }
    }

    #[test]
    fn every_line_uses_the_exact_owner_text_and_fixed_order() {
        let item = scored_item();
        let lines = context_lines(&item, &full_facts());
        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines.iter().map(|line| line.id).collect::<Vec<_>>(),
            vec![
                "expected_destinations",
                "destination_purpose",
                "program_type",
                "install_folder",
                "program_file",
            ]
        );
        assert_eq!(lines[0].label, "Expected destinations");
        assert_eq!(lines[0].value, "On the expected list for example-entry");
        assert_eq!(lines[1].label, "Destination purpose");
        assert_eq!(lines[1].value, "Update service, Content delivery network");
        assert_eq!(lines[2].label, "Program type");
        assert_eq!(lines[2].value, "Dual-use tool, Security program");
        assert_eq!(lines[3].label, "Install folder");
        assert_eq!(lines[3].value, "Not a usual folder for example-entry");
        assert_eq!(lines[4].label, "Program file");
        assert_eq!(lines[4].value, "Changed since last seen");
    }

    #[test]
    fn each_line_appears_and_disappears_with_its_own_fact() {
        let item = scored_item();
        for (id, facts) in [
            (
                "expected_destinations",
                ContextFacts {
                    expected_destination: Some(false),
                    ..ContextFacts::default()
                },
            ),
            (
                "destination_purpose",
                ContextFacts {
                    destination_purposes: vec!["telemetry".into()],
                    ..ContextFacts::default()
                },
            ),
            (
                "program_type",
                ContextFacts {
                    dual_use: true,
                    ..ContextFacts::default()
                },
            ),
            (
                "install_folder",
                ContextFacts {
                    install_folder_usual: Some(true),
                    ..ContextFacts::default()
                },
            ),
            (
                "program_file",
                ContextFacts {
                    program_file_changed: Some(false),
                    ..ContextFacts::default()
                },
            ),
        ] {
            let lines = context_lines(&item, &facts);
            assert_eq!(lines.len(), 1, "{id} should be the only visible line");
            assert_eq!(lines[0].id, id);
        }

        let empty = context_lines(&item, &ContextFacts::default());
        assert!(empty.is_empty(), "unknown facts hide every line");
        let unknown_purpose = context_lines(
            &item,
            &ContextFacts {
                destination_purposes: vec!["future-purpose".into()],
                ..ContextFacts::default()
            },
        );
        assert!(
            unknown_purpose.is_empty(),
            "unmapped future purpose ids remain unknown and hidden"
        );

        let mut without_entry = item.clone();
        without_entry.catalog_entry_name.clear();
        let lines = context_lines(&without_entry, &full_facts());
        assert!(!lines.iter().any(|line| line.id == "expected_destinations"));
        assert!(!lines.iter().any(|line| line.id == "install_folder"));
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn exact_negative_and_positive_fact_text_is_used() {
        let item = scored_item();
        let expected = context_lines(
            &item,
            &ContextFacts {
                expected_destination: Some(false),
                ..ContextFacts::default()
            },
        );
        assert_eq!(
            expected[0].value,
            "Not on the expected list for example-entry"
        );
        let install = context_lines(
            &item,
            &ContextFacts {
                install_folder_usual: Some(true),
                ..ContextFacts::default()
            },
        );
        assert_eq!(install[0].value, "Usual folder for example-entry");
        let file = context_lines(
            &item,
            &ContextFacts {
                program_file_changed: Some(false),
                ..ContextFacts::default()
            },
        );
        assert_eq!(file[0].value, "Unchanged since last seen");
    }

    #[test]
    fn sx08_lines_use_exact_keyed_text_and_follow_the_sx01_lines() {
        let mut item = scored_item();
        item.asn = "AS64500 Example Cloud Services".into();
        let mut facts = full_facts();
        facts.other_apps_same_destination = Some(2);
        facts.days_seen = Some(9);
        facts.traffic_24h = Some((2 * 1024 * 1024, 512 * 1024));
        let lines = context_lines(&item, &facts);
        assert_eq!(lines.len(), 9);
        assert_eq!(
            lines.iter().map(|line| line.id).collect::<Vec<_>>(),
            vec![
                "expected_destinations",
                "destination_purpose",
                "program_type",
                "install_folder",
                "program_file",
                "shared_destination",
                "days_seen",
                "traffic_24h",
                "network_owner_type",
            ]
        );
        assert_eq!(lines[5].label, "Shared destination");
        assert_eq!(lines[5].value, "Also used by 2 other applications");
        assert_eq!(lines[6].label, "Application history");
        assert_eq!(lines[6].value, "Seen on 9 days");
        assert_eq!(lines[7].label, "Traffic in the last 24 hours");
        assert_eq!(lines[7].value, "2.0 MiB received, 512.0 KiB sent");
        assert_eq!(lines[8].label, "Network owner type");
        assert_eq!(lines[8].value, "cloud");
    }

    #[test]
    fn sx08_singular_forms_and_zero_sharing_are_exact() {
        let item = scored_item();
        let one_app = context_lines(
            &item,
            &ContextFacts {
                other_apps_same_destination: Some(1),
                ..ContextFacts::default()
            },
        );
        assert_eq!(one_app[0].value, "Also used by 1 other application");
        let zero_apps = context_lines(
            &item,
            &ContextFacts {
                other_apps_same_destination: Some(0),
                ..ContextFacts::default()
            },
        );
        assert_eq!(zero_apps[0].value, "Also used by 0 other applications");
        let one_day = context_lines(
            &item,
            &ContextFacts {
                days_seen: Some(1),
                ..ContextFacts::default()
            },
        );
        assert_eq!(one_day[0].value, "Seen on 1 day");
    }

    #[test]
    fn sx08_lines_hide_exactly_when_their_fact_is_unknown() {
        let item = scored_item();
        assert!(context_lines(&item, &ContextFacts::default()).is_empty());
        for facts in [
            ContextFacts {
                other_apps_same_destination: Some(0),
                ..ContextFacts::default()
            },
            ContextFacts {
                days_seen: Some(3),
                ..ContextFacts::default()
            },
            ContextFacts {
                traffic_24h: Some((1, 2)),
                ..ContextFacts::default()
            },
        ] {
            assert_eq!(
                context_lines(&item, &facts).len(),
                1,
                "each SX08 fact must produce exactly its own line"
            );
        }
        assert!(
            context_lines(&item, &sx08_facts())
                .iter()
                .all(|line| line.id != "network_owner_type"),
            "the fixture ASN has no exact keyword so the owner line stays hidden"
        );
    }

    #[test]
    fn network_owner_type_matches_only_exact_whole_word_keywords() {
        for (owner, expected) in [
            ("AS12345 Hetzner Hosting", Some(NetworkOwnerType::Hosting)),
            ("Amazon Cloud Services", Some(NetworkOwnerType::Cloud)),
            ("ACME CDN Group", Some(NetworkOwnerType::Cdn)),
            ("Example isp", Some(NetworkOwnerType::Isp)),
            ("AS64500 Example Net", None),
            ("Cloudflare", None),
            ("Hostinger International", None),
            ("CLOUDFLARENET", None),
            ("", None),
            ("AS15169 Google LLC", None),
        ] {
            assert_eq!(network_owner_type_fact(owner), expected, "{owner}");
        }
        assert_eq!(
            network_owner_type_fact("Telekom ISP Cloud"),
            Some(NetworkOwnerType::Isp),
            "the first exact keyword token in the name decides deterministically"
        );
    }

    #[test]
    fn every_sx08_keyed_string_is_registered() {
        for key in [
            SHARING_LABEL_KEY,
            SHARING_VALUE_KEY,
            SHARING_VALUE_ONE_KEY,
            DAYS_SEEN_LABEL_KEY,
            DAYS_SEEN_VALUE_KEY,
            DAYS_SEEN_VALUE_ONE_KEY,
            TRAFFIC_LABEL_KEY,
            TRAFFIC_VALUE_KEY,
            OWNER_TYPE_LABEL_KEY,
            OWNER_TYPE_HOSTING_KEY,
            OWNER_TYPE_CLOUD_KEY,
            OWNER_TYPE_CDN_KEY,
            OWNER_TYPE_ISP_KEY,
            CONTEXT_HELP_LABEL_KEY,
            CONTEXT_HELP_TEXT_KEY,
        ] {
            assert!(
                scorecard_context_text(key).is_some(),
                "missing keyed string {key}"
            );
        }
        assert_eq!(scorecard_context_text("scorecard.context.unknown"), None);
    }

    #[test]
    fn post_scoring_fact_derivation_preserves_unknown_boundaries() {
        assert_eq!(
            expected_destination_fact("cdn.example.com", &["example.com".into()]),
            Some(true)
        );
        assert_eq!(
            expected_destination_fact("badexample.com", &["example.com".into()]),
            Some(false)
        );
        assert_eq!(expected_destination_fact("cdn.example.com", &[]), None);

        assert_eq!(
            install_folder_fact(
                "/opt/example/bin/example",
                &["/opt/example".into()],
                1,
                1,
                "linux",
            ),
            Some(true),
            "a positive concrete folder match remains known even with another unresolved hint"
        );
        assert_eq!(
            install_folder_fact("/tmp/example", &["/opt/example".into()], 1, 0, "linux"),
            Some(false)
        );
        assert_eq!(
            install_folder_fact("/tmp/example", &["/opt/example".into()], 1, 1, "linux"),
            None,
            "unresolved hints make a negative install-folder claim unproven"
        );
        assert_eq!(
            install_folder_fact("/tmp/example", &[], 0, 0, "linux"),
            None
        );

        assert_eq!(
            program_file_changed_fact(
                "/opt/example/bin/example",
                "/opt/example/bin/example",
                Some(200),
                Some(200),
                true,
            ),
            Some(true)
        );
        assert_eq!(
            program_file_changed_fact(
                "/opt/example/bin/example",
                "/opt/example/bin/example",
                Some(300),
                Some(200),
                true,
            ),
            Some(false)
        );
        assert_eq!(
            program_file_changed_fact(
                "/opt/example/bin/example",
                "/opt/example/bin/example",
                Some(300),
                None,
                true,
            ),
            Some(false)
        );
        assert_eq!(
            program_file_changed_fact(
                "/opt/example/bin/example",
                "/other/example",
                Some(200),
                Some(200),
                true,
            ),
            None,
            "facts from another executable path are unknown rather than transferred"
        );
    }

    #[test]
    fn score_item_output_is_identical_when_context_lines_exist() {
        let context = ItemContext {
            item_key: "example|example.com".into(),
            app_key: "example".into(),
            host_key: "example.com".into(),
            app_name: "Example".into(),
            exe: "/opt/example/bin/example".into(),
            proto: "tcp".into(),
            remote_host: "example.com".into(),
            remote_ip: "192.0.2.10".into(),
            remote_ports: vec![ObservedPort {
                port: 443,
                proto: "tcp".into(),
            }],
            listen_all_endpoints: Vec::new(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
            states: vec!["ESTABLISHED".into()],
            first_seen: 10,
            last_seen: 20,
            start_hour: Some(12),
            catalog: None,
            catalog_available: true,
            blacklist: None,
            blacklist_checked: true,
            geo: Some(GeoInfo {
                country_code: "DE".into(),
                country_name: "Germany".into(),
                asn_org: "AS64500 Example".into(),
            }),
            geo_country_available: true,
            geo_asn_available: true,
            baseline: None,
            recent_starts: None,
            learning_enabled: false,
            bytes_24h: None,
            feedback: None,
            feedback_checked: true,
        };
        let without_lines = score_item(&context);
        let item = scored_item();
        let lines = context_lines(&item, &full_facts());
        assert_eq!(lines.len(), 5);
        let with_lines = score_item(&context);
        assert_eq!(without_lines, with_lines);
    }

    #[test]
    fn scoring_modules_do_not_reference_context_lines() {
        for (name, source) in [
            ("factors.rs", include_str!("factors.rs")),
            ("score.rs", include_str!("score.rs")),
            ("model.rs", include_str!("model.rs")),
        ] {
            assert!(
                !source.contains("context_lines"),
                "{name} references the module"
            );
            assert!(
                !source.contains("ContextLine"),
                "{name} references ContextLine"
            );
            assert!(
                !source.contains("ContextFacts"),
                "{name} references ContextFacts"
            );
        }
        let context = include_str!("context.rs");
        assert!(
            !context.contains("context_lines"),
            "ItemContext must not reference the context-lines module"
        );
        assert!(
            !context.contains("ContextFacts"),
            "display-only facts must not enter ItemContext"
        );
    }

    #[test]
    fn destination_purpose_table_covers_every_catalog_builder_tag_id() {
        let source = include_str!("../bin/catalog-builder.rs");
        let start = source
            .find("const DOMAIN_TAG_PURPOSES")
            .expect("builder tag table exists");
        let end = source[start..]
            .find("];")
            .map(|offset| start + offset)
            .expect("builder tag table ends");
        let builder_ids = source[start..end]
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                line.strip_prefix('"')
                    .and_then(|rest| rest.split('"').next())
                    .filter(|id| !id.is_empty())
            })
            .collect::<BTreeSet<_>>();
        let mapping_ids = DESTINATION_PURPOSE_LABELS
            .iter()
            .map(|(id, _)| *id)
            .collect::<BTreeSet<_>>();
        assert_eq!(mapping_ids, builder_ids);
        for (id, label) in DESTINATION_PURPOSE_LABELS {
            assert_eq!(destination_purpose_label(id), Some(*label));
        }
    }
}
