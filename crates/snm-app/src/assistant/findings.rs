use super::facts::{FactMap, UnixMillis};
use super::playbooks::PlaybookReference;
use super::{AssistantTypeError, validate_card_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{Display, Formatter, Write as _};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    Rule,
    App,
    Domain,
    Device,
    List,
    Service,
    System,
}

impl SubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::App => "app",
            Self::Domain => "domain",
            Self::Device => "device",
            Self::List => "list",
            Self::Service => "service",
            Self::System => "system",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Subject {
    pub kind: SubjectKind,
    pub id: String,
}

impl Subject {
    pub fn new(kind: SubjectKind, id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let id = id.into();
        if id.is_empty() {
            return Err(AssistantTypeError::EmptyIdentifier("subject id"));
        }
        Ok(Self { kind, id })
    }

    pub fn rule(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::Rule, id)
    }

    pub fn app(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::App, id)
    }

    pub fn domain(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::Domain, id)
    }

    pub fn device(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::Device, id)
    }

    pub fn list(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::List, id)
    }

    pub fn service(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::Service, id)
    }

    pub fn system(id: impl Into<String>) -> Result<Self, AssistantTypeError> {
        Self::new(SubjectKind::System, id)
    }

    pub(crate) fn canonical_fragment(&self) -> String {
        format!("{}|{}", self.kind.as_str(), encode_component(&self.id))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FindingKind(String);

impl FindingKind {
    pub fn new(value: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let value = value.into();
        validate_card_id(&value, "finding kind", 64)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for FindingKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StableKey(String);

impl StableKey {
    pub fn derive(kind: &FindingKind, subject: &Subject) -> Self {
        Self(format!(
            "{}|{}",
            kind.as_str(),
            subject.canonical_fragment()
        ))
    }

    pub fn from_canonical(value: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let value = value.into();
        if value.is_empty() {
            return Err(AssistantTypeError::EmptyIdentifier("stable finding key"));
        }
        if value.len() > 1024 {
            return Err(AssistantTypeError::IdentifierTooLong("stable finding key"));
        }
        if value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
            || value.matches('|').count() != 2
        {
            return Err(AssistantTypeError::InvalidIdentifierCharacter(
                "stable finding key",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for StableKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FindingId(String);

impl FindingId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub kind: FindingKind,
    pub severity: Severity,
    pub subject: Subject,
    pub facts: FactMap,
    pub first_seen: UnixMillis,
    pub playbook_id: PlaybookReference,
}

impl Finding {
    pub fn new(
        kind: FindingKind,
        severity: Severity,
        subject: Subject,
        facts: FactMap,
        first_seen: UnixMillis,
        playbook_id: PlaybookReference,
    ) -> Self {
        let stable_key = StableKey::derive(&kind, &subject);
        Self {
            id: FindingId(stable_key.as_str().to_owned()),
            kind,
            severity,
            subject,
            facts,
            first_seen,
            playbook_id,
        }
    }

    pub fn stable_key(&self) -> StableKey {
        StableKey::derive(&self.kind, &self.subject)
    }
}

fn encode_component(value: &str) -> String {
    if value.len() > 256 {
        let digest = Sha256::digest(value.as_bytes());
        let mut encoded = String::with_capacity(71);
        encoded.push_str("sha256-");
        for byte in digest.iter().copied() {
            let _ = write!(encoded, "{byte:02x}");
        }
        return encoded;
    }

    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(kind: &str, subject: Subject) -> Finding {
        Finding::new(
            FindingKind::new(kind).expect("valid finding kind"),
            Severity::Medium,
            subject,
            FactMap::new(),
            UnixMillis(1000),
            PlaybookReference::new(kind).expect("valid playbook reference"),
        )
    }

    #[test]
    fn stable_key_depends_only_on_kind_and_subject() {
        let subject = Subject::rule("rule 42/udp").expect("valid subject");
        let mut first = finding("PB-R01", subject.clone());
        let second = finding("PB-R01", subject);
        first.severity = Severity::High;
        assert_eq!(first.stable_key(), second.stable_key());
        assert_eq!(first.id.as_str(), first.stable_key().as_str());
        assert_eq!(first.stable_key().as_str(), "PB-R01|rule|rule%2042%2Fudp");
    }

    #[test]
    fn stable_keys_do_not_collide_across_subject_kinds_or_separators() {
        let rule = finding(
            "PB-R01",
            Subject::new(SubjectKind::Rule, "app|x").expect("valid subject"),
        );
        let app = finding(
            "PB-R01",
            Subject::new(SubjectKind::App, "x").expect("valid subject"),
        );
        assert_ne!(rule.stable_key(), app.stable_key());

        let plain = finding("PB-R01", Subject::rule("host name").expect("valid subject"));
        let separator = finding(
            "PB-R01",
            Subject::rule("host%20name").expect("valid subject"),
        );
        assert_ne!(plain.stable_key(), separator.stable_key());
    }

    #[test]
    fn long_subject_ids_use_a_deterministic_hashed_component() {
        let long = "x".repeat(300);
        let subject = Subject::device(long).expect("valid subject");
        let fragment = subject.canonical_fragment();
        assert!(fragment.starts_with("device|sha256-"));
        assert!(fragment.len() < 90);
    }

    #[test]
    fn canonical_stable_keys_validate_shape_and_printable_ascii() {
        let subject = Subject::app("example-app").expect("valid subject");
        let kind = FindingKind::new("PB-T05").expect("valid finding kind");
        let key = StableKey::derive(&kind, &subject);
        assert!(StableKey::from_canonical(key.as_str()).is_ok());
        assert!(StableKey::from_canonical("missing-separators").is_err());
        assert!(StableKey::from_canonical("PB-T05|app|white space").is_err());
    }
}
