pub const UNUSED_RULE_WITHOUT_HIT_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const UNUSED_RULE_MIN_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const RULE_WITHOUT_NOTE_MIN_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const RULES_WITHOUT_GROUP_THRESHOLD: i64 = 10;
pub const BROAD_PORT_RANGE_THRESHOLD_PORTS: i64 = 1000;

pub const LARGE_FIREWALL_RULE_LIST_THRESHOLD_RULES: i64 = 200;
pub const DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS: i64 = 90 * 24 * 60 * 60 * 1000;
pub const BROAD_REJECT_RULE_THRESHOLD_PORTS: i64 = 1000;
pub const INBOUND_ALLOW_MANY_PORTS_THRESHOLD: i64 = 100;
pub const VERY_LONG_TEMPORARY_RULE_SECONDS: i64 = 30 * 24 * 60 * 60;
pub const OLD_ONCE_RULE_MIN_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const BUSY_RULE_GROUP_THRESHOLD: i64 = 5;
pub const FORWARDED_RULE_WITHOUT_NOTE_MIN_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const UNUSED_FORWARDED_RULE_MIN_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub const FIREWALL_OFF_DURATION_MS: i64 = 10 * 60 * 1000;
pub const DAEMON_UNREACHABLE_DURATION_MS: i64 = 5 * 60 * 1000;
pub const SERVICE_CONNECT_STARTUP_GRACE_MS: i64 = 30 * 1000;
pub const APP_STARTUP_GRACE_MS: i64 = 60 * 1000;
pub const RULE_EXPIRY_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
/// Status facts retain enough expiry rows for the widest High-sensitivity
/// window; evaluators apply the actual scaled window at review time.
pub const RULE_EXPIRY_FACT_COLLECTION_WINDOW_MS: i64 = RULE_EXPIRY_WINDOW_MS * 2;
/// Review-worker filesystem metadata checks are bounded independently of
/// detection sensitivity: the caps protect worst-case work and are not firing
/// thresholds.
pub const RULE_PROGRAM_METADATA_MAX_PATHS: usize = 200;
pub const RULE_PROGRAM_METADATA_BUDGET_MS: u64 = 2_000;
/// Score history is stored once per UTC day. This is the normal minimum age
/// for the conservative end-of-day proof that a previous band entry is at
/// least 24 hours old; sensitivity scales it like other firing-age thresholds.
pub const SCORE_WORSE_PREVIOUS_MIN_AGE_MS: i64 = 24 * 60 * 60 * 1000;
pub const LIST_UPDATE_CONSECUTIVE_FAILURES_THRESHOLD: i64 = 3;

pub const STALE_LIST_OLDER_THAN_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const MANY_DESTINATIONS_THRESHOLD_HOSTS: i64 = 40;
pub const MANY_DESTINATIONS_WINDOW_MS: i64 = 10 * 60 * 1000;
pub const REPEATED_BLOCKS_THRESHOLD: i64 = 20;
pub const REPEATED_BLOCKS_WINDOW_MS: i64 = 60 * 60 * 1000;

pub const HEAVILY_BLOCKED_DOMAIN_THRESHOLD: i64 = 200;
pub const HEAVILY_BLOCKED_DOMAIN_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const ALLOW_LIST_SHORT_PATTERN_MAX_CHARS: usize = 4;
pub const CUSTOM_LIST_BAD_LINES_THRESHOLD: i64 = 5;
pub const DNS_RESOLVER_FAILURE_WINDOW_MS: i64 = 5 * 60 * 1000;

pub const DISTINCT_BLOCKED_DOMAINS_THRESHOLD: i64 = 50;
pub const BLOCKED_QUERY_SHARE_MIN_ROWS: i64 = 50;
pub const BLOCKED_QUERY_SHARE_MIN_PERCENT: i64 = 40;
pub const GATEWAY_KIND_MIN_CONFIDENCE: i64 = 50;
pub const LOW_DEVICE_KIND_CONFIDENCE: i64 = 40;
pub const MANY_MDNS_SERVICES_THRESHOLD: i64 = 5;
pub const TLS_CA_RENEWAL_WARNING_DAYS: i64 = 30;

pub const NEW_DEVICE_HOURS: i64 = 24;
pub const NEW_DEVICE_INVENTORY_WINDOW_MS: i64 = NEW_DEVICE_HOURS * 60 * 60 * 1000;
pub const MANY_OPEN_SERVICE_PORTS_THRESHOLD: i64 = 5;
pub const SHARED_ADDRESS_RECENT_WINDOW_MS: i64 = 60 * 60 * 1000;
pub const TLS_CERTIFICATE_ERRORS_THRESHOLD: i64 = 5;
pub const TLS_CERTIFICATE_ERRORS_WINDOW_MS: i64 = 60 * 60 * 1000;
pub const INBOUND_LISTED_ATTEMPTS_THRESHOLD: i64 = 3;
pub const EXACT_HEAVILY_BLOCKED_DOMAIN_THRESHOLD: i64 = 500;
pub const LISTED_DOMAIN_LOOKUP_THRESHOLD: i64 = 1;
pub const OUTBOUND_LISTED_CONNECTION_THRESHOLD: i64 = 1;
pub const DAILY_COUNTER_24H_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const DAILY_COUNTER_7D_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub const DNS_BEHAVIOR_WINDOW_MS: i64 = 10 * 60 * 1000;
pub const DNS_LONG_NAME_MIN_CHARS: usize = 60;
pub const DNS_LONG_NAME_DISTINCT_THRESHOLD: i64 = 20;
pub const DNS_UNUSUAL_QUERY_TYPE_THRESHOLD: i64 = 20;
pub const DNS_FAILING_LOOKUP_DISTINCT_THRESHOLD: i64 = 30;
pub const DNS_RANDOM_NAME_DISTINCT_THRESHOLD: i64 = 10;
pub const DNS_RANDOM_MAIN_LABEL_MIN_CHARS: usize = 12;
pub const DNS_RANDOM_MIN_ENTROPY_BITS_X100: i64 = 380;
pub const DNS_LOOKALIKE_MIN_LABEL_CHARS: usize = 8;
pub const DNS_MOSTLY_BLOCKED_MIN_LOOKUPS: i64 = 50;
pub const DNS_MOSTLY_BLOCKED_MIN_PERCENT: i64 = 80;

pub const LONG_OPEN_CONNECTION_THRESHOLD_MS: i64 = 24 * 60 * 60 * 1000;
pub const PARALLEL_CONNECTIONS_THRESHOLD: i64 = 100;
pub const NO_RECORDED_NAME_DISTINCT_THRESHOLD: i64 = 5;
pub const DEVICE_NOT_SEEN_THRESHOLD_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub const GEOIP_DATABASE_OLDER_THAN_MS: i64 = 180 * 24 * 60 * 60 * 1000;
pub const CATALOG_BUILD_OLDER_THAN_MS: i64 = 180 * 24 * 60 * 60 * 1000;
pub const ASSISTANT_DATA_NEAR_LIMIT_PERCENT: i64 = 90;
/// Owner-visible 500 MB free-space floor. MB is decimal here, unlike the
/// separate explicit 10 MiB Assistant logical-content bound.
pub const LOW_DISK_SPACE_THRESHOLD_BYTES: i64 = 500_000_000;
pub const INTEGRITY_CHECK_INTERVAL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub const NETWORK_HISTORY_MIN_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const NEW_APP_FIRST_USE_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const APP_PORT_HISTORY_MIN_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const APP_PORT_FIRST_USE_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const APP_PORT_INACTIVITY_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;

// DET-21 defaults for the owner-approved new-rule cards. The numbers live
// here and only here so no evaluator can hard-code them later. PB-B03 uses
// the unusual-hour value as a fixed evidence window because its approved
// wording says exactly 14 days.
pub const UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS: i64 = 14 * 24 * 60 * 60 * 1000;
pub const REFUSED_CONNECTIONS_PER_MINUTE_THRESHOLD: i64 = 20;
pub const PROMPT_FATIGUE_PER_DAY_THRESHOLD: i64 = 5;

/// Sensitivity multiplies detection thresholds that fire when a measured
/// count, age, duration, share, or port span reaches the centralized value:
/// Low x2 (less sensitive), Normal x1, High x0.5 (more sensitive). High and
/// inverse-Low halving round down but never below 1 so a threshold can never
/// collapse to zero and fire unconditionally.
pub fn scale_direct(value: i64, sensitivity: super::settings::AssistantSensitivity) -> i64 {
    match sensitivity {
        super::settings::AssistantSensitivity::Low => value.saturating_mul(2),
        super::settings::AssistantSensitivity::Normal => value,
        super::settings::AssistantSensitivity::High => (value / 2).max(1),
    }
}

/// Inverse-direction thresholds fire when a value falls below the centralized
/// number (confidence minimums, renewal-warning windows) or when an event is
/// included inside a recency window. Making them larger would be more
/// sensitive, so Low halves and High doubles them.
pub fn scale_inverse(value: i64, sensitivity: super::settings::AssistantSensitivity) -> i64 {
    match sensitivity {
        super::settings::AssistantSensitivity::Low => (value / 2).max(1),
        super::settings::AssistantSensitivity::Normal => value,
        super::settings::AssistantSensitivity::High => value.saturating_mul(2),
    }
}

#[cfg(test)]
mod tests {
    use super::super::settings::AssistantSensitivity;
    use super::*;

    #[test]
    fn direct_scaling_doubles_low_and_halves_high_without_reaching_zero() {
        assert_eq!(scale_direct(20, AssistantSensitivity::Normal), 20);
        assert_eq!(scale_direct(20, AssistantSensitivity::Low), 40);
        assert_eq!(scale_direct(20, AssistantSensitivity::High), 10);
        assert_eq!(scale_direct(5, AssistantSensitivity::High), 2);
        assert_eq!(scale_direct(1, AssistantSensitivity::High), 1);
        assert_eq!(
            scale_direct(i64::MAX - 1, AssistantSensitivity::Low),
            i64::MAX
        );
    }

    #[test]
    fn inverse_scaling_halves_low_and_doubles_high() {
        assert_eq!(scale_inverse(50, AssistantSensitivity::Normal), 50);
        assert_eq!(scale_inverse(50, AssistantSensitivity::Low), 25);
        assert_eq!(scale_inverse(50, AssistantSensitivity::High), 100);
        assert_eq!(scale_inverse(1, AssistantSensitivity::Low), 1);
        assert_eq!(
            scale_inverse(i64::MAX - 1, AssistantSensitivity::High),
            i64::MAX
        );
    }

    #[test]
    fn det21_new_rule_defaults_are_centralized() {
        assert_eq!(UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS, 14 * 24 * 60 * 60 * 1000);
        assert_eq!(REFUSED_CONNECTIONS_PER_MINUTE_THRESHOLD, 20);
        assert_eq!(PROMPT_FATIGUE_PER_DAY_THRESHOLD, 5);
        assert_eq!(REPEATED_BLOCKS_THRESHOLD, 20);
        assert_eq!(REPEATED_BLOCKS_WINDOW_MS, 60 * 60 * 1000);
        assert_eq!(MANY_DESTINATIONS_THRESHOLD_HOSTS, 40);
        assert_eq!(MANY_DESTINATIONS_WINDOW_MS, 10 * 60 * 1000);
        assert_eq!(NETWORK_HISTORY_MIN_AGE_MS, 7 * 24 * 60 * 60 * 1000);
        assert_eq!(EXACT_HEAVILY_BLOCKED_DOMAIN_THRESHOLD, 500);
        assert_eq!(LISTED_DOMAIN_LOOKUP_THRESHOLD, 1);
        assert_eq!(OUTBOUND_LISTED_CONNECTION_THRESHOLD, 1);
        assert_eq!(INBOUND_LISTED_ATTEMPTS_THRESHOLD, 3);
        assert_eq!(NEW_APP_FIRST_USE_WINDOW_MS, 24 * 60 * 60 * 1000);
        assert_eq!(
            APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS,
            24 * 60 * 60 * 1000
        );
        assert_eq!(APP_PORT_HISTORY_MIN_AGE_MS, 14 * 24 * 60 * 60 * 1000);
        assert_eq!(APP_PORT_FIRST_USE_WINDOW_MS, 24 * 60 * 60 * 1000);
        assert_eq!(APP_PORT_INACTIVITY_WINDOW_MS, 30 * 24 * 60 * 60 * 1000);
        assert_eq!(RULE_PROGRAM_METADATA_MAX_PATHS, 200);
        assert_eq!(RULE_PROGRAM_METADATA_BUDGET_MS, 2_000);
        assert_eq!(SCORE_WORSE_PREVIOUS_MIN_AGE_MS, 24 * 60 * 60 * 1000);
    }

    #[test]
    fn dt26b_dns_behavior_defaults_are_centralized() {
        assert_eq!(DNS_BEHAVIOR_WINDOW_MS, 10 * 60 * 1000);
        assert_eq!(DNS_LONG_NAME_MIN_CHARS, 60);
        assert_eq!(DNS_LONG_NAME_DISTINCT_THRESHOLD, 20);
        assert_eq!(DNS_UNUSUAL_QUERY_TYPE_THRESHOLD, 20);
        assert_eq!(DNS_FAILING_LOOKUP_DISTINCT_THRESHOLD, 30);
        assert_eq!(DNS_RANDOM_NAME_DISTINCT_THRESHOLD, 10);
        assert_eq!(DNS_RANDOM_MAIN_LABEL_MIN_CHARS, 12);
        assert_eq!(DNS_RANDOM_MIN_ENTROPY_BITS_X100, 380);
        assert_eq!(DNS_LOOKALIKE_MIN_LABEL_CHARS, 8);
        assert_eq!(DNS_MOSTLY_BLOCKED_MIN_LOOKUPS, 50);
        assert_eq!(DNS_MOSTLY_BLOCKED_MIN_PERCENT, 80);
    }

    #[test]
    fn dt27b_network_device_defaults_are_centralized() {
        assert_eq!(LONG_OPEN_CONNECTION_THRESHOLD_MS, 24 * 60 * 60 * 1000);
        assert_eq!(PARALLEL_CONNECTIONS_THRESHOLD, 100);
        assert_eq!(NO_RECORDED_NAME_DISTINCT_THRESHOLD, 5);
        assert_eq!(DEVICE_NOT_SEEN_THRESHOLD_MS, 30 * 24 * 60 * 60 * 1000);
    }

    #[test]
    fn dt28b_app_health_defaults_are_centralized() {
        assert_eq!(GEOIP_DATABASE_OLDER_THAN_MS, 180 * 24 * 60 * 60 * 1000);
        assert_eq!(CATALOG_BUILD_OLDER_THAN_MS, 180 * 24 * 60 * 60 * 1000);
        assert_eq!(ASSISTANT_DATA_NEAR_LIMIT_PERCENT, 90);
        assert_eq!(LOW_DISK_SPACE_THRESHOLD_BYTES, 500_000_000);
        assert_eq!(INTEGRITY_CHECK_INTERVAL_MS, 7 * 24 * 60 * 60 * 1000);
    }
}
