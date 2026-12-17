use super::{AssistantTypeError, validate_lower_key};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

pub type FactMap = BTreeMap<FactKey, FactValue>;

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);

impl From<i64> for UnixMillis {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FactKey(String);

impl FactKey {
    pub fn new(value: impl Into<String>) -> Result<Self, AssistantTypeError> {
        let value = value.into();
        validate_lower_key(&value, "fact key", 128)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for FactKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum FactValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    TimestampUnixMs(i64),
    DurationMs(u64),
    TextList(Vec<String>),
    IntegerList(Vec<i64>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactSource {
    FirewallRules,
    FirewallStatus,
    AdblockStatus,
    AdblockRecentQueries,
    DaemonStatus,
    TlsInspectionStatus,
    DnsBypassConfig,
    ForwardedDeviceRules,
    Scorecard,
    ThreatIndicatorHits,
    NetworkInventory,
    DaemonAudit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub key: FactKey,
    pub value: FactValue,
    pub source: FactSource,
    pub observed_at: UnixMillis,
}

impl Fact {
    pub fn new(
        key: FactKey,
        value: FactValue,
        source: FactSource,
        observed_at: UnixMillis,
    ) -> Self {
        Self {
            key,
            value,
            source,
            observed_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactSnapshot {
    pub collected_at: UnixMillis,
    pub facts: Vec<Fact>,
    pub unavailable_sources: Vec<FactSource>,
}

impl FactSnapshot {
    pub fn new(
        collected_at: UnixMillis,
        facts: Vec<Fact>,
        unavailable_sources: Vec<FactSource>,
    ) -> Self {
        let mut facts = facts;
        facts.sort_by(|left, right| {
            left.key
                .cmp(&right.key)
                .then_with(|| left.source.cmp(&right.source))
                .then_with(|| left.value.cmp(&right.value))
                .then_with(|| left.observed_at.cmp(&right.observed_at))
        });
        facts.dedup();
        let mut unavailable_sources = unavailable_sources;
        unavailable_sources.sort_unstable();
        unavailable_sources.dedup();
        Self {
            collected_at,
            facts,
            unavailable_sources,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_fact_map_serializes_deterministically() {
        let mut facts = FactMap::new();
        facts.insert(
            FactKey::new("rule_age_days").expect("valid fact key"),
            FactValue::Integer(15),
        );
        facts.insert(
            FactKey::new("allows_any").expect("valid fact key"),
            FactValue::Boolean(true),
        );

        let first = serde_json::to_string(&facts).expect("typed facts serialize");
        let second = serde_json::to_string(&facts).expect("typed facts serialize again");
        assert_eq!(first, second);
        assert_eq!(
            first,
            "{\"allows_any\":{\"type\":\"boolean\",\"value\":true},\"rule_age_days\":{\"type\":\"integer\",\"value\":15}}"
        );

        let decoded: FactMap = serde_json::from_str(&first).expect("typed facts deserialize");
        assert_eq!(decoded, facts);
    }

    #[test]
    fn fact_keys_reject_untyped_or_unbounded_identifiers() {
        assert!(FactKey::new("rule_age_days").is_ok());
        assert!(FactKey::new("").is_err());
        assert!(FactKey::new("Rule Age").is_err());
        assert!(FactKey::new("x".repeat(129)).is_err());
    }

    #[test]
    fn fact_snapshot_normalizes_input_order_deterministically() {
        let fact = Fact::new(
            FactKey::new("daemon_running").expect("valid fact key"),
            FactValue::Boolean(true),
            FactSource::DaemonStatus,
            UnixMillis(10),
        );
        let first = FactSnapshot::new(
            UnixMillis(20),
            vec![fact.clone(), fact.clone()],
            vec![FactSource::DaemonAudit, FactSource::DaemonAudit],
        );
        let second = FactSnapshot::new(
            UnixMillis(20),
            vec![fact.clone()],
            vec![FactSource::DaemonAudit],
        );
        assert_eq!(first, second);
        assert_eq!(first.facts, vec![fact]);
        assert_eq!(first.unavailable_sources, vec![FactSource::DaemonAudit]);
    }
}
