pub mod adjust;
pub mod app_health;
pub mod app_health_detectors;
pub mod baseline;
pub mod baseline_purpose;
pub mod catalog;
pub mod cleanup;
pub mod daily_counters;
pub mod dns_detectors;
pub mod evidence;
pub mod facts;
pub mod findings;
pub mod glossary;
pub mod host_match;
pub mod mute;
pub mod network_device_detectors;
pub mod network_history;
pub mod playbooks;
pub mod program_files;
pub mod protection_checklist;
pub mod review;
pub mod rolling_windows;
pub mod rules_policy;
pub mod settings;
pub mod status_history;
pub mod store;
pub mod suggest;
pub mod threats_dns_network_tls;
pub mod thresholds;
pub mod ui_glue;

use std::error::Error;
use std::fmt::{Display, Formatter};

pub use app_health_detectors::{
    CaptureHealthAssessment, CaptureHealthInput, FileAgeAssessment, FileAgeInput,
    FreeSpaceAssessment, FreeSpaceInput, IntegrityCheckAssessment, IntegrityCheckInput,
    IntegrityCheckRecord, IntegrityCheckResult, StorageRatioAssessment, StorageRatioInput,
    VersionBuildAgeAssessment, VersionBuildAgeInput, assess_capture_health, assess_file_age,
    assess_free_space, assess_integrity_check, assess_storage_ratio, assess_version_build_age,
};
pub use baseline::{
    AssistantBaselineApp, AssistantBaselineClearStats, AssistantBaselineDestination,
    AssistantBaselineHour, AssistantBaselineIngestor, BASELINE_DESTINATION_RETENTION_SECS,
    BASELINE_HOURLY_RETENTION_SECS, BASELINE_MAX_DESTINATIONS_PER_APP, BASELINE_MIN_AGE_SECS,
    BASELINE_MIN_CONNECTIONS, BaselineFileStamp, baseline_app, baseline_apps_for_keys,
    baseline_destinations, baseline_hours, baseline_hours_for_apps, baseline_ready,
    clear_learned_data, executable_file_stamp,
};
pub use baseline_purpose::{
    BaselinePurposeEvalContext, BaselinePurposeEvaluation, evaluate_baseline_purpose,
};
pub use catalog::{CatalogEvalContext, CatalogEvaluation, evaluate_catalog};
pub use daily_counters::{
    AssistantDailyCounterIngestor, DAILY_COUNTER_FLUSH_INTERVAL_MS, DAILY_COUNTER_RETENTION_DAYS,
    DAILY_COUNTER_SETTING_SINCE_MS, DAILY_DOMAIN_ROWS_PER_DAY_CAP, DAILY_THREAT_ROWS_PER_DAY_CAP,
    DailyCounterClearStats, DailyCounterSnapshot, DailyDomainCounter, DailyThreatCounter,
    daily_counter_snapshot, utc_day_key,
};
pub use dns_detectors::{
    DnsBlockedLookupRatio, DnsCountScope, DnsCountSubject, DnsNameWindowSummary,
    DnsQueryObservation, ascii_case_insensitive_levenshtein, blocked_lookup_ratios_by_app,
    blocked_ratio_reaches, dns_name_is_builtin_content_network, dns_name_matches_any_suffix,
    dns_name_matches_exact_or_dot_boundary, failing_name_counts, is_random_looking_dns_name,
    long_name_counts_by_app, look_alike_service_match, random_looking_name_counts_by_app,
    shannon_entropy_bits, unusual_query_type_counts_by_app,
};
pub use evidence::{
    EvidenceConfidence, EvidenceFactLine, EvidencePresentation, confidence_for_lines,
    declared_evidence_ids, evidence_lines_for_card, format_duration_ms, format_fact_value,
    format_port_list, infer_legacy_confidence_rule, present_evidence,
};
pub use facts::{
    CatalogPortMetadataBatch, DAEMON_AUDIT_IPC_AVAILABLE, Fact, FactCollectorInput, FactKey,
    FactMap, FactSnapshot, FactSource, FactValue, UnixMillis, collect_facts, sanitize_fact_text,
    scoped_fact_key,
};
pub use findings::{Finding, FindingId, FindingKind, Severity, StableKey, Subject, SubjectKind};
pub use host_match::{
    host_matches_exact_or_dot_boundary, normalize_host_for_exact_or_dot_boundary_match,
};
pub use mute::{
    MAX_APP_MUTE_KEY_BYTES, canonical_app_mute_key, finding_app_key_candidates,
    finding_matches_muted_app, primary_app_mute_key, primary_app_mute_key_for_findings,
    primary_app_mute_key_from_facts,
};
pub use network_device_detectors::{
    AppDestinationRecord, ConnectionStartTime, CountryFirstSeenRecord, DeviceLastSeenRecord,
    FirstSeenCountryAssessment, ForwardingRuleAddressReferenceKind, ForwardingRuleAddressShape,
    ForwardingRuleDirection, ForwardingRuleMatchBy, ForwardingRuleOldAddressReference,
    LongOpenConnectionAssessment, NoRecordedNameCount, OpenConnectionEndpoint,
    ParallelConnectionCount, UnseenDevice, assess_first_seen_country, assess_long_open_connection,
    devices_unseen_for_at_least, forwarding_rules_referencing_old_device_address, newly_open_ports,
    no_recorded_name_counts_reaching, parallel_connection_counts_reaching,
};
pub use network_history::{
    AssistantNetworkHistoryIngestor, NETWORK_HISTORY_APP_RETENTION_MS,
    NETWORK_HISTORY_DEVICE_RETENTION_MS, NETWORK_HISTORY_FLUSH_INTERVAL_MS,
    NETWORK_HISTORY_MAX_APPS, NETWORK_HISTORY_MAX_COUNTRIES, NETWORK_HISTORY_MAX_DEVICES,
    NETWORK_HISTORY_MAX_PORTS_PER_APP, NETWORK_HISTORY_PORT_RETENTION_MS, NetworkHistoryApp,
    NetworkHistoryClearStats, NetworkHistoryCountry, NetworkHistoryDevice, NetworkHistoryPort,
    NetworkHistorySnapshot, executable_mtime_ms, network_history_snapshot_for_apps,
};
pub use playbooks::{
    ConsequenceLabels, EMBEDDED_PLAYBOOK_COUNT, EMBEDDED_PLAYBOOK_IDS, KNOWN_ADJUST_TARGETS,
    MAX_CARD_CONFIDENCE_FACT_RULES, MAX_CARD_EVIDENCE_FACT_IDS, MAX_CARD_RELATED_IDS,
    MAX_CARD_SUGGESTED_OPTION_IDS, MAX_CARD_TEXT_WORDS, MIN_SUPPORTED_PLAYBOOK_SCHEMA_VERSION,
    PLAYBOOK_SCHEMA_VERSION, PlaybookAdjust, PlaybookCard, PlaybookConfidenceFactRule,
    PlaybookEvidenceGroup, PlaybookEvidenceStrength, PlaybookGroup, PlaybookLoadError,
    PlaybookReference, PlaybookRenderError, PlaybookSet, PlaybookValidationIssue,
    RETIRED_DUPLICATE_PLAYBOOKS, RenderedPlaybookCard, STARTING_PLAYBOOK_COUNT,
    STARTING_PLAYBOOK_IDS, SUGGESTED_OPTION_KEEP_WATCHING, SUGGESTED_OPTION_MUTE_APP,
    embedded_playbooks, is_known_adjust_target, load_playbook_cards_json,
    playbook_reference_for_finding, render_playbook_card, retired_duplicate_replacement,
    stable_rendered_output,
};
pub use program_files::{
    ProgramFileState, ProgramPathCheckReport, append_program_file_facts, check_rule_program_paths,
};
pub use protection_checklist::{
    PROTECTION_CHECKLIST_ROW_COUNT, ProtectionChecklistRow, ProtectionChecklistRowKey,
    ProtectionChecklistState, checklist_text, evaluate_protection_checklist,
    protection_checklist_states,
};
pub use review::{
    FindingCase, ItemFindingsSummary, MAX_PRESENTED_FINDINGS, MAX_RETAINED_FINDINGS, compare_cases,
    compare_findings, finding_states_for_persistence, findings_for_item, merge_into_cases,
    ordered_findings, presented_cases, retain_findings, review_cases,
};
pub use rolling_windows::{
    AssistantRollingWindows, BlockedAttemptWindows, ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS,
    ROLLING_BLOCKED_ATTEMPT_MINUTES, ROLLING_DESTINATION_MAX_APPS,
    ROLLING_DESTINATION_RING_ENTRIES_PER_APP, RollingWindowsSnapshot,
    observe_connections as observe_rolling_window_connections,
};
pub use rules_policy::{
    DeferredPolicyCard, RulesPolicyContext, RulesPolicyEvaluation, deferred_rules_policy_cards,
    evaluate_rules_policy,
};
pub use settings::{
    AssistantFindingGroup, AssistantSensitivity, LEARN_NORMAL_SETTING, REVIEW_ENABLED_SETTING,
    SENSITIVITY_SETTING, db_emission_allows_kind, emission_allows_kind, finding_group_enabled,
    format_bytes, informational_hidden_at_low_sensitivity, learn_normal_enabled, review_enabled,
    sensitivity, set_finding_group_enabled, set_learn_normal_enabled, set_review_enabled,
    set_sensitivity,
};
pub use store::{
    ASSISTANT_DATA_SIZE_LIMIT_BYTES, ASSISTANT_FEEDBACK_RETENTION_SECS, AssistantAppMute,
    AssistantCoverage, AssistantDismissal, AssistantFeedback, AssistantFindingState,
    AssistantLocalDataSummary, AssistantPruneStats, AssistantResetStats, DismissalScope,
    FeedbackVote,
};
pub use suggest::{
    AssistantSuggestionAction, AssistantSuggestionSet, AssistantSuggestionView,
    CHECK_DETAILS_FIRST_TEXT, MAX_SUGGESTED_NEXT_STEPS, SuggestionAdjustInput,
    SuggestionItemContext, enrich_finding_facts_with_suggestion_context, suggested_next_steps,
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
