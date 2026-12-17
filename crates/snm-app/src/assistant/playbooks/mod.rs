use super::{AssistantTypeError, validate_card_id};
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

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
