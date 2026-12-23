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
/// Unknown facts are omitted. The five line kinds are the complete set, so the
/// returned vector can never exceed the details-panel limit of five lines.
pub fn context_lines(item: &ScoredItem, facts: &ContextFacts) -> Vec<ContextLine> {
    let mut lines = Vec::with_capacity(5);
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

    lines.truncate(5);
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
