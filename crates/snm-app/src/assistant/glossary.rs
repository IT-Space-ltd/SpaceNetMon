use super::facts::{FactKey, FactMap, fact_value_text};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter, Write as _};
use std::sync::OnceLock;

pub const GLOSSARY_SCHEMA_VERSION: u32 = 1;
pub const MAX_GLOSSARY_DEFINITION_WORDS: usize = 25;
pub const GLOSSARY_LINK_PREFIX: &str = "glossary:";
pub const APPROVED_GLOSSARY_SHA256: &str =
    "9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10";
pub const EMBEDDED_GLOSSARY_TERM_COUNT: usize = 44;
pub const GLOSSARY_CALLOUT_ENTRY_LIMIT: usize = 4;

const EMBEDDED_GLOSSARY_JSON: &str = include_str!("glossary.json");

const REQUIRED_TERM_IDS: &[&str] = &[
    "dns",
    "resolver",
    "tls",
    "port",
    "listener",
    "beaconing",
    "cleartext",
    "threat-list",
    "baseline",
    "asn",
    "cdn",
];

const FORBIDDEN_DEFINITION_WORDS: &[&str] = &[
    "safe",
    "secure",
    "dangerous",
    "malware",
    "hacked",
    "infected",
    "trusted",
    "virus",
];

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTerm {
    pub id: String,
    pub term: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub definition: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GlossaryMatchKey {
    key: String,
    id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlossarySet {
    terms: Vec<GlossaryTerm>,
    by_id: BTreeMap<String, usize>,
    match_keys: Vec<GlossaryMatchKey>,
}

impl GlossarySet {
    pub fn len(&self) -> usize {
        self.terms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, GlossaryTerm> {
        self.terms.iter()
    }

    pub fn get(&self, id: &str) -> Option<&GlossaryTerm> {
        self.by_id.get(id).map(|index| &self.terms[*index])
    }

    pub fn entries_for_ids(&self, ids: &[String]) -> Vec<GlossaryTerm> {
        ids.iter().filter_map(|id| self.get(id).cloned()).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlossaryLoadError {
    pub issues: Vec<String>,
}

impl GlossaryLoadError {
    fn parse(message: impl Into<String>) -> Self {
        Self {
            issues: vec![message.into()],
        }
    }
}

impl Display for GlossaryLoadError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(
            formatter,
            "glossary validation failed with {} issue(s)",
            self.issues.len()
        )?;
        for issue in &self.issues {
            writeln!(formatter, "- {issue}")?;
        }
        Ok(())
    }
}

impl Error for GlossaryLoadError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGlossaryDocument {
    schema_version: u32,
    terms: Vec<GlossaryTerm>,
}

pub fn load_glossary_json(input: &str) -> Result<GlossarySet, GlossaryLoadError> {
    let document: RawGlossaryDocument = serde_json::from_str(input)
        .map_err(|error| GlossaryLoadError::parse(format!("invalid glossary JSON: {error}")))?;
    validate_document(document)
}

pub fn embedded_glossary() -> Result<&'static GlossarySet, GlossaryLoadError> {
    static EMBEDDED: OnceLock<Result<GlossarySet, GlossaryLoadError>> = OnceLock::new();
    match EMBEDDED.get_or_init(load_embedded_glossary) {
        Ok(set) => Ok(set),
        Err(error) => Err(error.clone()),
    }
}

fn load_embedded_glossary() -> Result<GlossarySet, GlossaryLoadError> {
    let mut issues = Vec::new();
    let digest = Sha256::digest(EMBEDDED_GLOSSARY_JSON.as_bytes());
    let mut actual_digest = String::with_capacity(64);
    for byte in digest {
        let _ = write!(actual_digest, "{byte:02x}");
    }
    if actual_digest != APPROVED_GLOSSARY_SHA256 {
        issues.push(format!(
            "embedded glossary SHA-256 {actual_digest} does not match owner-approved {APPROVED_GLOSSARY_SHA256}"
        ));
    }
    match load_glossary_json(EMBEDDED_GLOSSARY_JSON) {
        Ok(set) => {
            if set.len() != EMBEDDED_GLOSSARY_TERM_COUNT {
                issues.push(format!(
                    "embedded glossary has {} terms, expected {EMBEDDED_GLOSSARY_TERM_COUNT}",
                    set.len()
                ));
            }
            if issues.is_empty() {
                Ok(set)
            } else {
                Err(GlossaryLoadError { issues })
            }
        }
        Err(error) => {
            issues.extend(error.issues);
            Err(GlossaryLoadError { issues })
        }
    }
}

fn validate_document(document: RawGlossaryDocument) -> Result<GlossarySet, GlossaryLoadError> {
    let mut issues = Vec::new();
    if document.schema_version != GLOSSARY_SCHEMA_VERSION {
        issues.push(format!(
            "unsupported glossary schema version {}; expected {GLOSSARY_SCHEMA_VERSION}",
            document.schema_version
        ));
    }
    if document.terms.is_empty() {
        issues.push("glossary must contain at least one term".to_string());
    }
    if document.terms.len() > 64 {
        issues.push(format!(
            "glossary has {} terms over the 64-term bound",
            document.terms.len()
        ));
    }

    let mut ids = BTreeSet::new();
    let mut keys = BTreeMap::<String, String>::new();
    let mut match_keys = Vec::new();
    let present_ids = document
        .terms
        .iter()
        .map(|term| term.id.as_str())
        .collect::<BTreeSet<_>>();
    for required in REQUIRED_TERM_IDS {
        if !present_ids.contains(required) {
            issues.push(format!("required glossary term id {required} is missing"));
        }
    }

    for (index, term) in document.terms.iter().enumerate() {
        validate_id(&term.id, &mut issues, index);
        if !ids.insert(term.id.clone()) {
            issues.push(format!("term {}: duplicate id {}", index + 1, term.id));
        }
        validate_text_shape("term", &term.term, index, &mut issues);
        validate_definition(&term.definition, index, &mut issues);
        insert_match_key(
            &term.term,
            &term.id,
            index,
            &mut keys,
            &mut match_keys,
            &mut issues,
        );
        if term.aliases.len() > 8 {
            issues.push(format!(
                "term {} ({}) has {} aliases over the 8-alias bound",
                index + 1,
                term.id,
                term.aliases.len()
            ));
        }
        for alias in &term.aliases {
            validate_text_shape("alias", alias, index, &mut issues);
            insert_match_key(
                alias,
                &term.id,
                index,
                &mut keys,
                &mut match_keys,
                &mut issues,
            );
        }
    }

    if !issues.is_empty() {
        return Err(GlossaryLoadError { issues });
    }
    match_keys.sort_by(|left, right| {
        right
            .key
            .len()
            .cmp(&left.key.len())
            .then_with(|| left.key.cmp(&right.key))
            .then_with(|| left.id.cmp(&right.id))
    });
    let by_id = document
        .terms
        .iter()
        .enumerate()
        .map(|(index, term)| (term.id.clone(), index))
        .collect();
    Ok(GlossarySet {
        terms: document.terms,
        by_id,
        match_keys,
    })
}

fn validate_id(id: &str, issues: &mut Vec<String>, index: usize) {
    if id.is_empty() {
        issues.push(format!("term {}: id must not be empty", index + 1));
        return;
    }
    if id.len() > 64 {
        issues.push(format!("term {}: id {id} is over 64 bytes", index + 1));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || id.starts_with('-')
        || id.ends_with('-')
        || id.contains("--")
    {
        issues.push(format!(
            "term {}: id {id} is not lowercase hyphenated ASCII",
            index + 1
        ));
    }
}

fn validate_text_shape(kind: &str, value: &str, index: usize, issues: &mut Vec<String>) {
    if value.trim().is_empty() {
        issues.push(format!("term {}: {kind} must not be empty", index + 1));
    }
    if value.len() > 80 {
        issues.push(format!("term {}: {kind} is over 80 bytes", index + 1));
    }
    if value.chars().any(char::is_control) {
        issues.push(format!(
            "term {}: {kind} contains a control character",
            index + 1
        ));
    }
}

fn validate_definition(definition: &str, index: usize, issues: &mut Vec<String>) {
    if definition.trim().is_empty() {
        issues.push(format!("term {}: definition must not be empty", index + 1));
        return;
    }
    if definition.len() > 240 {
        issues.push(format!("term {}: definition is over 240 bytes", index + 1));
    }
    if definition.chars().any(char::is_control) {
        issues.push(format!(
            "term {}: definition contains a control character or line break",
            index + 1
        ));
    }
    if !matches!(definition.chars().last(), Some('.' | '!' | '?')) {
        issues.push(format!(
            "term {}: definition must end in a sentence terminator",
            index + 1
        ));
    }
    let words = definition.split_whitespace().count();
    if words > MAX_GLOSSARY_DEFINITION_WORDS {
        issues.push(format!(
            "term {}: definition has {words} words over the {MAX_GLOSSARY_DEFINITION_WORDS}-word limit",
            index + 1
        ));
    }
    let lowercase = definition.to_ascii_lowercase();
    for forbidden in FORBIDDEN_DEFINITION_WORDS {
        if lowercase
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|word| word == *forbidden)
        {
            issues.push(format!(
                "term {}: definition uses forbidden judgmental word {forbidden}",
                index + 1
            ));
        }
    }
}

fn insert_match_key(
    value: &str,
    id: &str,
    index: usize,
    keys: &mut BTreeMap<String, String>,
    match_keys: &mut Vec<GlossaryMatchKey>,
    issues: &mut Vec<String>,
) {
    let key = value.to_ascii_lowercase();
    if key.trim().is_empty() || key.chars().any(char::is_control) {
        return;
    }
    if let Some(existing) = keys.get(&key) {
        issues.push(format!(
            "term {}: match key {key:?} duplicates term id {existing}",
            index + 1
        ));
        return;
    }
    keys.insert(key.clone(), id.to_string());
    match_keys.push(GlossaryMatchKey {
        key,
        id: id.to_string(),
    });
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlossedStaticText {
    pub markdown: String,
    pub term_ids: Vec<String>,
}

/// Decorates one static playbook-text fragment with glossary links. Matching
/// is deliberately small and deterministic: exact canonical/alias keys only,
/// ASCII-case-insensitive, left-to-right, longest valid key at each position,
/// with Unicode alphanumeric boundaries. No stemming or fuzzy matching is
/// attempted.
pub fn decorate_static_text(text: &str, glossary: &GlossarySet) -> GlossedStaticText {
    let mut markdown = String::with_capacity(text.len() + 32);
    let mut term_ids = Vec::new();
    let mut plain_start = 0;
    let mut cursor = 0;
    while cursor < text.len() {
        let Some(match_key) = longest_match_at(text, cursor, glossary) else {
            cursor += text[cursor..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        if plain_start < cursor {
            markdown.push_str(&markdown_escape_plain(&text[plain_start..cursor]));
        }
        let end = cursor + match_key.key.len();
        markdown.push('[');
        markdown.push_str(&markdown_escape_plain(&text[cursor..end]));
        markdown.push_str("](");
        markdown.push_str(GLOSSARY_LINK_PREFIX);
        markdown.push_str(&match_key.id);
        markdown.push(')');
        if !term_ids.contains(&match_key.id) {
            term_ids.push(match_key.id.clone());
        }
        cursor = end;
        plain_start = end;
    }
    if plain_start < text.len() {
        markdown.push_str(&markdown_escape_plain(&text[plain_start..]));
    }
    GlossedStaticText { markdown, term_ids }
}

fn longest_match_at<'a>(
    text: &str,
    position: usize,
    glossary: &'a GlossarySet,
) -> Option<&'a GlossaryMatchKey> {
    glossary.match_keys.iter().find(|match_key| {
        let end = position + match_key.key.len();
        let Some(candidate) = text.get(position..end) else {
            return false;
        };
        candidate.eq_ignore_ascii_case(&match_key.key)
            && !unicode_alphanumeric_before(text, position)
            && !unicode_alphanumeric_after(text, end)
    })
}

fn unicode_alphanumeric_before(text: &str, position: usize) -> bool {
    text[..position]
        .chars()
        .next_back()
        .is_some_and(char::is_alphanumeric)
}

fn unicode_alphanumeric_after(text: &str, position: usize) -> bool {
    text[position..]
        .chars()
        .next()
        .is_some_and(char::is_alphanumeric)
}

/// Escapes plain text for the CommonMark subset used by Slint StyledText.
/// Backslash-escaping every ASCII punctuation character is conservative but
/// intentional: substituted facts cannot become markup, links, fake glossary
/// terms, headings, list markers, HTML, or code spans.
pub fn markdown_escape_plain(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        // `\u{e541}` is the private-use byte Slint markdown reserves for
        // compile-time interpolation placeholders; a stray one in runtime
        // input would be read as a missing argument. Other control characters
        // except the layout-significant newline/tab are invisible garbage in
        // rendered text, so both classes are dropped rather than escaped.
        if character == '\u{e541}'
            || (character.is_control() && character != '\n' && character != '\t')
        {
            continue;
        }
        if character.is_ascii_punctuation() {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlossedTemplate {
    pub plain: String,
    pub markdown: String,
    pub term_ids: Vec<String>,
}

/// Renders a playbook template while keeping static approved text and
/// substituted fact values separate. Static fragments are glossary-decorated;
/// fact values are only Markdown-escaped and are never scanned for terms.
/// The plain output intentionally preserves the pre-existing template
/// substitution semantics byte for byte.
pub fn render_template_with_glossary(
    template: &str,
    facts: &FactMap,
    glossary: Option<&GlossarySet>,
    missing: &mut BTreeSet<String>,
    malformed: &mut bool,
) -> GlossedTemplate {
    let mut rendered = GlossedTemplate::default();
    let mut cursor = 0;
    while let Some(open_offset) = template[cursor..].find('{') {
        let open = cursor + open_offset;
        push_static_template_text(&template[cursor..open], glossary, &mut rendered);
        let after_open = open + 1;
        let Some(close_offset) = template[after_open..].find('}') else {
            *malformed = true;
            push_static_template_text(&template[open..], glossary, &mut rendered);
            cursor = template.len();
            break;
        };
        let close = after_open + close_offset;
        let name = &template[after_open..close];
        if name.is_empty() || name.contains('{') || name.contains('}') {
            *malformed = true;
            push_static_template_text(&template[open..=close], glossary, &mut rendered);
        } else if let Ok(key) = FactKey::new(name) {
            if let Some(value) = facts.get(&key) {
                let substituted = fact_value_text(value);
                rendered.plain.push_str(&substituted);
                rendered
                    .markdown
                    .push_str(&markdown_escape_plain(&substituted));
            } else {
                missing.insert(name.to_owned());
                push_static_template_text(&template[open..=close], glossary, &mut rendered);
            }
        } else {
            *malformed = true;
            push_static_template_text(&template[open..=close], glossary, &mut rendered);
        }
        cursor = close + 1;
    }
    push_static_template_text(&template[cursor..], glossary, &mut rendered);
    rendered
}

fn push_static_template_text(
    text: &str,
    glossary: Option<&GlossarySet>,
    rendered: &mut GlossedTemplate,
) {
    if text.is_empty() {
        return;
    }
    rendered.plain.push_str(text);
    if let Some(glossary) = glossary {
        let decorated = decorate_static_text(text, glossary);
        rendered.markdown.push_str(&decorated.markdown);
        for id in decorated.term_ids {
            if !rendered.term_ids.contains(&id) {
                rendered.term_ids.push(id);
            }
        }
    } else {
        rendered.markdown.push_str(&markdown_escape_plain(text));
    }
}

/// Appends term ids to `target`, skipping ids already present, so merged
/// multi-card rows keep first-occurrence deterministic ordering.
pub fn merge_glossary_term_ids(target: &mut Vec<String>, ids: &[String]) {
    for id in ids {
        if !target.contains(id) {
            target.push(id.clone());
        }
    }
}

pub fn glossary_link_id(link: &str) -> Option<&str> {
    link.strip_prefix(GLOSSARY_LINK_PREFIX)
}

/// Plain-text body of the bounded in-panel definition callout. At most
/// `max_entries` terms are listed so the callout stays small at reduced panel
/// widths; every term remains individually reachable through its underline.
pub fn format_glossary_entries_plain(entries: &[GlossaryTerm], max_entries: usize) -> String {
    let mut lines = entries
        .iter()
        .take(max_entries)
        .map(|entry| format!("{} — {}", entry.term, entry.definition))
        .collect::<Vec<_>>();
    if entries.len() > max_entries {
        lines.push(format!(
            "…and {} more term(s); click an underlined term for its definition.",
            entries.len() - max_entries
        ));
    }
    lines.join("\n")
}

/// Test-only inverse of the generated markdown subset: removes `glossary:`
/// link wrappers and backslash escapes so tests can prove the visible text of
/// a styled field is byte-identical to its plain counterpart. This is exact
/// only for text produced by [`decorate_static_text`]/
/// [`render_template_with_glossary`], which never emit other markup.
#[cfg(test)]
pub(crate) fn strip_glossary_markup(markdown: &str) -> String {
    let mut output = String::new();
    let mut chars = markdown.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\\' {
            if let Some(next) = chars.next() {
                output.push(next);
            }
            continue;
        }
        if character == '[' {
            let mut label = String::new();
            let mut closed = false;
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    if let Some(escaped) = chars.next() {
                        label.push(escaped);
                    }
                    continue;
                }
                if inner == ']' {
                    closed = true;
                    break;
                }
                label.push(inner);
            }
            if closed && chars.peek() == Some(&'(') {
                chars.next();
                for inner in chars.by_ref() {
                    if inner == ')' {
                        break;
                    }
                }
                output.push_str(&label);
            } else {
                output.push('[');
                output.push_str(&label);
                if closed {
                    output.push(']');
                }
            }
            continue;
        }
        output.push(character);
    }
    output
}

#[cfg(test)]
mod tests {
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
}
