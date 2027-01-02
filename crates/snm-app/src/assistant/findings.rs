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
        for byte in digest.iter() {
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
#[path = "../../../../tests/unit/snm-app/assistant/findings.rs"]
mod tests;
