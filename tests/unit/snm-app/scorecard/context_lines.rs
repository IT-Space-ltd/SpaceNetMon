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
        (
            "factors.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/factors.rs"),
        ),
        (
            "score.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/score.rs"),
        ),
        (
            "model.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/model.rs"),
        ),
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
    let context = include_str!("../../../../crates/snm-app/src/scorecard/context.rs");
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
    let source = include_str!("../../../../crates/snm-app/src/bin/catalog-builder.rs");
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
