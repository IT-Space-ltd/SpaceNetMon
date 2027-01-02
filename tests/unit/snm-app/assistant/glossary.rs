use super::*;
use crate::assistant::facts::FactValue;
use serde_json::json;

fn modified_embedded_document(change: impl Fn(&mut serde_json::Value)) -> String {
    let mut document: serde_json::Value =
        serde_json::from_str(EMBEDDED_GLOSSARY_JSON).expect("embedded glossary JSON parses");
    change(&mut document);
    serde_json::to_string(&document).expect("modified glossary serializes")
}

#[test]
fn embedded_glossary_matches_owner_approved_table() {
    let digest = Sha256::digest(EMBEDDED_GLOSSARY_JSON.as_bytes());
    let mut actual = String::new();
    for byte in digest {
        let _ = write!(actual, "{byte:02x}");
    }
    assert_eq!(actual, APPROVED_GLOSSARY_SHA256);
    let glossary = embedded_glossary().expect("embedded glossary validates");
    assert_eq!(glossary.len(), EMBEDDED_GLOSSARY_TERM_COUNT);
    assert!(!glossary.is_empty());
    assert_eq!(glossary.iter().count(), EMBEDDED_GLOSSARY_TERM_COUNT);
    let entries = glossary.entries_for_ids(&["dns".to_string(), "not-a-term".to_string()]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, "dns");
    assert_eq!(
        format_glossary_entries_plain(&entries, 1),
        format!("{} — {}", entries[0].term, entries[0].definition)
    );
    assert_eq!(glossary_link_id("glossary:tls"), Some("tls"));
    assert_eq!(glossary_link_id("tls"), None);
    for required in REQUIRED_TERM_IDS {
        assert!(glossary.get(required).is_some(), "missing {required}");
    }
    let replacements = [
        (
            "scorecard",
            "SpaceNetMon's local assessment that scores a program's connections to a destination using several evidence factors.",
        ),
        (
            "tls",
            "The encryption protocol that protects HTTPS and many other network connections.",
        ),
        (
            "hit-count",
            "The number of times traffic or a lookup matched an indicator, rule, or filtering entry.",
        ),
        (
            "interface",
            "Either a network connection point on a device, or a web page used to manage a service.",
        ),
        (
            "listener",
            "A program waiting for incoming connections on a port.",
        ),
    ];
    for (id, definition) in replacements {
        assert_eq!(
            glossary
                .get(id)
                .expect("approved replacement term")
                .definition,
            definition
        );
    }
}

#[test]
fn validation_rejects_long_duplicate_and_judgmental_definitions() {
    let error = load_glossary_json("not json").expect_err("invalid JSON fails");
    let rendered = error.to_string();
    assert!(rendered.contains("glossary validation failed with 1 issue(s)"));
    assert!(rendered.contains("invalid glossary JSON:"));

    let long = modified_embedded_document(|document| {
        document["terms"][0]["definition"] = json!(vec!["word"; 26].join(" ") + ".");
    });
    let error = load_glossary_json(&long).expect_err("26-word definition fails");
    assert!(
        error
            .issues
            .iter()
            .any(|issue| issue.contains("26 words over the 25-word limit"))
    );

    let duplicate = modified_embedded_document(|document| {
        document["terms"][1]["aliases"][0] = json!("dns");
    });
    let error = load_glossary_json(&duplicate).expect_err("duplicate key fails");
    assert!(
        error
            .issues
            .iter()
            .any(|issue| issue.contains("match key \"dns\" duplicates"))
    );

    let judgmental = modified_embedded_document(|document| {
        document["terms"][0]["definition"] = json!("This safe naming service answers lookups.");
    });
    let error = load_glossary_json(&judgmental).expect_err("judgmental word fails");
    assert!(
        error
            .issues
            .iter()
            .any(|issue| issue.contains("forbidden judgmental word safe"))
    );
}

#[test]
fn matching_is_longest_case_insensitive_alias_and_boundary_aware() {
    let glossary = embedded_glossary().expect("embedded glossary validates");
    let decorated = decorate_static_text("TLS inspection and TLSx; routed traffic", glossary);
    assert_eq!(
        decorated.markdown,
        "[TLS inspection](glossary:tls-inspection) and TLSx\\; [routed traffic](glossary:forwarding)"
    );
    assert_eq!(
        decorated.term_ids,
        vec!["tls-inspection".to_string(), "forwarding".to_string()]
    );

    let lowercase = decorate_static_text("tls uses a local tls proxy", glossary);
    assert!(
        lowercase
            .markdown
            .contains("[tls](glossary:tls) uses a [local tls proxy](glossary:tls-proxy)"),
        "{}",
        lowercase.markdown
    );
    let bounded = decorate_static_text("äTLS TLSä TLS", glossary);
    assert_eq!(bounded.markdown.matches("](glossary:tls)").count(), 1);
}

#[test]
fn template_rendering_preserves_plain_text_and_protects_fact_values() {
    let glossary = embedded_glossary().expect("embedded glossary validates");
    let mut facts = FactMap::new();
    facts.insert(
        FactKey::new("app").expect("fact key"),
        FactValue::Text("evil [DNS](https://bad.example) *TLS*".to_string()),
    );
    facts.insert(
        FactKey::new("port").expect("fact key"),
        FactValue::Integer(53),
    );
    let mut missing = BTreeSet::new();
    let mut malformed = false;
    let rendered = render_template_with_glossary(
        "Before {app} after DNS port {port}.",
        &facts,
        Some(glossary),
        &mut missing,
        &mut malformed,
    );
    assert!(missing.is_empty());
    assert!(!malformed);
    assert_eq!(
        rendered.plain,
        "Before evil [DNS](https://bad.example) *TLS* after DNS port 53."
    );
    assert_eq!(rendered.markdown.matches("](glossary:").count(), 2);
    assert!(!rendered.markdown.contains("](https://bad.example)"));
    assert!(
        slint::StyledText::from_markdown(&rendered.markdown).is_ok(),
        "generated markdown must parse: {}",
        rendered.markdown
    );
}

#[test]
fn equal_length_match_keys_sort_alphabetically_for_deterministic_decoration() {
    let tied = modified_embedded_document(|document| {
        document["terms"][0]["aliases"]
            .as_array_mut()
            .expect("first term aliases")
            .extend([json!("aaa"), json!("bbb"), json!("ccc")]);
    });
    let glossary = load_glossary_json(&tied).expect("equal-length aliases validate");
    let keys = glossary
        .match_keys
        .iter()
        .map(|entry| entry.key.as_str())
        .collect::<Vec<_>>();
    let positions = ["aaa", "bbb", "ccc"]
        .into_iter()
        .map(|key| {
            keys.iter()
                .position(|candidate| *candidate == key)
                .expect(key)
        })
        .collect::<Vec<_>>();
    assert!(positions[0] < positions[1]);
    assert!(positions[1] < positions[2]);
}
