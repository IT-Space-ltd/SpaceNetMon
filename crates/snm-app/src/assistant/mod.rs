pub mod adjust;
pub mod facts;
pub mod findings;
pub mod model_helper;
pub mod model_package;
pub mod playbooks;
pub mod review;
pub mod rewrite;
pub mod rules_policy;
pub mod settings;
pub mod store;
pub mod threats_dns_network_tls;
pub mod thresholds;
pub mod ui_glue;

use std::error::Error;
use std::fmt::{Display, Formatter};

pub use facts::{
    DAEMON_AUDIT_IPC_AVAILABLE, Fact, FactCollectorInput, FactKey, FactMap, FactSnapshot,
    FactSource, FactValue, UnixMillis, collect_facts, sanitize_fact_text, scoped_fact_key,
};
pub use findings::{Finding, FindingId, FindingKind, Severity, StableKey, Subject, SubjectKind};
pub use playbooks::{
    ConsequenceLabels, EMBEDDED_PLAYBOOK_COUNT, EMBEDDED_PLAYBOOK_IDS, KNOWN_ADJUST_TARGETS,
    MAX_CARD_TEXT_WORDS, PLAYBOOK_SCHEMA_VERSION, PlaybookAdjust, PlaybookCard, PlaybookGroup,
    PlaybookLoadError, PlaybookReference, PlaybookRenderError, PlaybookSet,
    PlaybookValidationIssue, RenderedPlaybookCard, STARTING_PLAYBOOK_COUNT, STARTING_PLAYBOOK_IDS,
    embedded_playbooks, is_known_adjust_target, load_playbook_cards_json,
    playbook_reference_for_finding, render_playbook_card, stable_rendered_output,
};
pub use review::{
    FindingCase, MAX_PRESENTED_FINDINGS, MAX_RETAINED_FINDINGS, compare_cases, compare_findings,
    finding_states_for_persistence, merge_into_cases, ordered_findings, presented_cases,
    retain_findings, review_cases,
};
pub use rules_policy::{
    DeferredPolicyCard, RulesPolicyContext, RulesPolicyEvaluation, deferred_rules_policy_cards,
    evaluate_rules_policy,
};
pub use settings::{
    DEFAULT_IDLE_UNLOAD_SECONDS, DEFAULT_MODEL_THREADS, IDLE_UNLOAD_SECONDS_SETTING,
    MAX_IDLE_UNLOAD_SECONDS, MODEL_ENABLED_SETTING, MODEL_THREADS_SETTING, REVIEW_ENABLED_SETTING,
    available_thread_count, format_bytes, idle_unload_seconds, max_configurable_model_threads,
    model_enabled, model_status_text, model_threads, parse_idle_unload_seconds, parse_threads,
    review_enabled, set_idle_unload_seconds, set_model_enabled, set_model_threads,
    set_review_enabled,
};
pub use store::{
    ASSISTANT_CACHE_RETENTION_SECS, ASSISTANT_DATA_SIZE_LIMIT_BYTES,
    ASSISTANT_FEEDBACK_RETENTION_SECS, AssistantCacheEntry, AssistantCoverage, AssistantDismissal,
    AssistantFeedback, AssistantFindingState, AssistantLocalDataSummary, AssistantPruneStats,
    AssistantResetStats, CacheKey, DismissalScope, FeedbackVote,
};
pub use threats_dns_network_tls::{
    ThreatsDnsNetworkTlsContext, ThreatsDnsNetworkTlsEvaluation,
    deferred_threats_dns_network_tls_cards, evaluate_threats_dns_network_tls,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistantTypeError {
    EmptyIdentifier(&'static str),
    IdentifierTooLong(&'static str),
    InvalidIdentifierCharacter(&'static str),
}

impl Display for AssistantTypeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyIdentifier(name) => write!(formatter, "{name} must not be empty"),
            Self::IdentifierTooLong(name) => write!(formatter, "{name} is too long"),
            Self::InvalidIdentifierCharacter(name) => {
                write!(formatter, "{name} contains an invalid character")
            }
        }
    }
}

impl Error for AssistantTypeError {}

pub(crate) fn validate_lower_key(
    value: &str,
    name: &'static str,
    max_len: usize,
) -> Result<(), AssistantTypeError> {
    if value.is_empty() {
        return Err(AssistantTypeError::EmptyIdentifier(name));
    }
    if value.len() > max_len {
        return Err(AssistantTypeError::IdentifierTooLong(name));
    }
    if value.bytes().any(|byte| {
        !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.'))
    }) {
        return Err(AssistantTypeError::InvalidIdentifierCharacter(name));
    }
    Ok(())
}

pub(crate) fn validate_card_id(
    value: &str,
    name: &'static str,
    max_len: usize,
) -> Result<(), AssistantTypeError> {
    if value.is_empty() {
        return Err(AssistantTypeError::EmptyIdentifier(name));
    }
    if value.len() > max_len {
        return Err(AssistantTypeError::IdentifierTooLong(name));
    }
    if value.bytes().any(|byte| {
        !(byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_'))
    }) {
        return Err(AssistantTypeError::InvalidIdentifierCharacter(name));
    }
    Ok(())
}
