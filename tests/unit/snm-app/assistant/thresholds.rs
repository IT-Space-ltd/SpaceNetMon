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
