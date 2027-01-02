use super::*;

fn connection<'a>(app_key: &'a str, destination: &'a str, port: u16) -> OpenConnectionEndpoint<'a> {
    OpenConnectionEndpoint {
        app_key,
        destination,
        port,
    }
}

fn country<'a>(country_code: &'a str, first_seen_ms: i64) -> CountryFirstSeenRecord<'a> {
    CountryFirstSeenRecord {
        country: country_code,
        first_seen_ms,
    }
}

fn app_destination<'a>(app_key: &'a str, destination: &'a str) -> AppDestinationRecord<'a> {
    AppDestinationRecord {
        app_key,
        destination,
    }
}

fn rule_shape<'a>(
    rule_id: &'a str,
    device_addresses: &'a [&'a str],
    match_by: ForwardingRuleMatchBy,
    direction: ForwardingRuleDirection,
    enabled: bool,
) -> ForwardingRuleAddressShape<'a> {
    ForwardingRuleAddressShape {
        rule_id,
        device_addresses,
        match_by,
        direction,
        enabled,
    }
}

fn last_seen<'a>(device_key: &'a str, last_seen_ms: Option<i64>) -> DeviceLastSeenRecord<'a> {
    DeviceLastSeenRecord {
        device_key,
        last_seen_ms,
    }
}

#[test]
fn long_open_detection_uses_the_exact_inclusive_duration_boundary() {
    let start = ConnectionStartTime::Known { unix_ms: 1_000 };
    assert_eq!(
        assess_long_open_connection(start, 10_999, 10_000, false),
        LongOpenConnectionAssessment::BelowThreshold { elapsed_ms: 9_999 }
    );
    assert_eq!(
        assess_long_open_connection(start, 11_000, 10_000, false),
        LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms: 10_000 }
    );
    assert!(assess_long_open_connection(start, 11_001, 10_000, false).reaches_threshold());
}

#[test]
fn long_open_detection_keeps_unknown_start_and_exclusion_distinct() {
    assert_eq!(
        assess_long_open_connection(ConnectionStartTime::Unknown, 11_000, 10_000, false),
        LongOpenConnectionAssessment::StartTimeUnknown
    );
    assert_eq!(
        assess_long_open_connection(ConnectionStartTime::Unknown, 11_000, 10_000, true),
        LongOpenConnectionAssessment::StartTimeUnknown
    );
    assert_eq!(
        assess_long_open_connection(
            ConnectionStartTime::Known { unix_ms: 1_000 },
            50_000,
            10_000,
            true,
        ),
        LongOpenConnectionAssessment::AlwaysConnectedExcluded
    );
}

#[test]
fn long_open_detection_clamps_clock_skew_to_zero_elapsed() {
    assert_eq!(
        assess_long_open_connection(
            ConnectionStartTime::Known { unix_ms: 20_000 },
            10_000,
            0,
            false,
        ),
        LongOpenConnectionAssessment::ReachesThreshold { elapsed_ms: 0 }
    );
    assert_eq!(
        assess_long_open_connection(
            ConnectionStartTime::Known { unix_ms: 20_000 },
            10_000,
            1,
            false,
        ),
        LongOpenConnectionAssessment::BelowThreshold { elapsed_ms: 0 }
    );
}

#[test]
fn timestamp_elapsed_calculation_saturates_extreme_spans() {
    assert_eq!(
        assess_long_open_connection(
            ConnectionStartTime::Known { unix_ms: i64::MIN },
            i64::MAX,
            u64::MAX,
            false,
        ),
        LongOpenConnectionAssessment::ReachesThreshold {
            elapsed_ms: u64::MAX,
        }
    );
}

#[test]
fn first_country_observation_accepts_only_the_row_created_by_this_connection() {
    let history = [country("NL", 10_000)];
    assert_eq!(
        assess_first_seen_country_observation(history, "nl", 10_000, Some(0), 20_000, 5_000,),
        FirstSeenCountryAssessment::NewCountry
    );
    assert_eq!(
        assess_first_seen_country_observation(history, "nl", 11_000, Some(0), 20_000, 5_000,),
        FirstSeenCountryAssessment::AlreadySeen {
            first_seen_ms: 10_000
        }
    );
    assert_eq!(
        assess_first_seen_country_observation(history, "nl", 10_000, Some(18_000), 20_000, 5_000,),
        FirstSeenCountryAssessment::AlreadySeen {
            first_seen_ms: 10_000
        }
    );
}

#[test]
fn parallel_connection_counts_use_exact_groups_and_the_inclusive_threshold() {
    let rows = parallel_connection_counts_reaching(
        [
            connection("alpha", "192.0.2.10", 443),
            connection("alpha", "192.0.2.10", 443),
            connection("alpha", "192.0.2.10", 443),
            connection("alpha", "192.0.2.10", 80),
            connection("beta", "192.0.2.10", 443),
            connection("alpha", "192.0.2.11", 443),
        ],
        3,
    );
    assert_eq!(
        rows,
        vec![ParallelConnectionCount {
            app_key: "alpha",
            destination: "192.0.2.10",
            port: 443,
            count: 3,
        }]
    );
}

#[test]
fn parallel_connection_counts_canonicalise_ip_literals_but_not_application_keys() {
    let rows = parallel_connection_counts_reaching(
        [
            connection("alpha", "2001:db8::10", 443),
            connection("alpha", "2001:DB8:0:0:0:0:0:10", 443),
            connection("alpha", "2001:db8::10", 443),
            connection("Alpha", "2001:db8::10", 443),
        ],
        3,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].app_key, "alpha");
    assert_eq!(rows[0].count, 3);
}

#[test]
fn parallel_connection_counts_handle_empty_and_unattributed_inputs() {
    assert!(parallel_connection_counts_reaching([], 1).is_empty());
    assert!(
        parallel_connection_counts_reaching(
            [
                connection("", "192.0.2.10", 443),
                connection("  ", "192.0.2.10", 443),
                connection("alpha", "", 443),
                connection("alpha", "  ", 443),
            ],
            1,
        )
        .is_empty()
    );
}

#[test]
fn parallel_connection_counts_sort_deterministically() {
    let rows = parallel_connection_counts_reaching(
        [
            connection("beta", "192.0.2.20", 443),
            connection("alpha", "192.0.2.20", 444),
            connection("alpha", "192.0.2.10", 443),
            connection("beta", "192.0.2.20", 443),
            connection("alpha", "192.0.2.20", 444),
            connection("alpha", "192.0.2.10", 443),
        ],
        2,
    );
    assert_eq!(
        rows.iter()
            .map(|row| (row.app_key, row.destination, row.port))
            .collect::<Vec<_>>(),
        vec![
            ("alpha", "192.0.2.10", 443),
            ("alpha", "192.0.2.20", 444),
            ("beta", "192.0.2.20", 443),
        ]
    );
}

#[test]
fn first_seen_country_uses_the_exact_inclusive_history_age_boundary() {
    let history = [country("US", 10)];
    assert_eq!(
        assess_first_seen_country(history, "DE", Some(1_000), 10_999, 10_000),
        FirstSeenCountryAssessment::InsufficientHistory
    );
    assert_eq!(
        assess_first_seen_country(history, "DE", Some(1_000), 11_000, 10_000),
        FirstSeenCountryAssessment::NewCountry
    );
}

#[test]
fn first_seen_country_reports_insufficient_history_for_empty_or_missing_history_facts() {
    assert_eq!(
        assess_first_seen_country([], "DE", None, 11_000, 0),
        FirstSeenCountryAssessment::InsufficientHistory
    );
    assert_eq!(
        assess_first_seen_country([country("US", 10)], "DE", None, 11_000, 0),
        FirstSeenCountryAssessment::InsufficientHistory
    );
    assert_eq!(
        assess_first_seen_country([country("US", 10)], "", Some(0), 11_000, 0),
        FirstSeenCountryAssessment::InsufficientHistory
    );
}

#[test]
fn first_seen_country_matches_country_codes_without_case_or_space_noise() {
    assert_eq!(
        assess_first_seen_country(
            [country("us", 200), country("US", 90)],
            " US ",
            None,
            1_000,
            60_000,
        ),
        FirstSeenCountryAssessment::AlreadySeen { first_seen_ms: 90 }
    );
}

#[test]
fn no_recorded_name_counts_use_distinct_destinations_and_the_inclusive_threshold() {
    let rows = no_recorded_name_counts_reaching(
        [
            app_destination("alpha", "203.0.113.10"),
            app_destination("alpha", "203.0.113.10"),
            app_destination("alpha", "203.0.113.11"),
            app_destination("alpha", "192.0.2.20"),
            app_destination("beta", "203.0.113.12"),
        ],
        ["192.0.2.20"],
        2,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].app_key, "alpha");
    assert_eq!(rows[0].count(), 2);
    assert_eq!(rows[0].destinations, ["203.0.113.10", "203.0.113.11"]);
}

#[test]
fn no_recorded_name_counts_canonicalise_ip_literals_in_the_named_set() {
    let rows = no_recorded_name_counts_reaching(
        [
            app_destination("alpha", "2001:db8::10"),
            app_destination("alpha", "203.0.113.10"),
        ],
        ["2001:DB8:0:0:0:0:0:10"],
        1,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].destinations, ["203.0.113.10"]);
}

#[test]
fn no_recorded_name_counts_keep_zero_count_groups_at_a_zero_threshold() {
    let rows = no_recorded_name_counts_reaching(
        [
            app_destination("alpha", "192.0.2.20"),
            app_destination("beta", "203.0.113.10"),
        ],
        ["192.0.2.20"],
        0,
    );
    assert_eq!(
        rows.iter()
            .map(|row| (row.app_key, row.count()))
            .collect::<Vec<_>>(),
        vec![("alpha", 0), ("beta", 1)]
    );
}

#[test]
fn no_recorded_name_counts_handle_empty_inputs() {
    assert!(no_recorded_name_counts_reaching([], [], 1).is_empty());
    assert!(
        no_recorded_name_counts_reaching(
            [
                app_destination("", "203.0.113.10"),
                app_destination("alpha", "")
            ],
            [],
            1,
        )
        .is_empty()
    );
}

#[test]
fn newly_open_ports_are_sorted_unique_and_only_in_current_records() {
    assert_eq!(
        newly_open_ports(&[80, 443], &[22, 80, 22, 443, 8_080]),
        vec![22, 8_080]
    );
    assert!(newly_open_ports(&[80], &[]).is_empty());
    assert_eq!(newly_open_ports(&[], &[443, 80]), vec![80, 443]);
}

#[test]
fn forwarding_rule_address_diff_reports_rule_shape_and_old_references() {
    let ip_addresses = ["192.0.2.10", "192.0.2.10", "192.0.2.20"];
    let mac_addresses = ["192.0.2.10"];
    let rows = forwarding_rules_referencing_old_device_address(
        "192.0.2.10",
        "192.0.2.20",
        [
            rule_shape(
                "ip-rule",
                &ip_addresses,
                ForwardingRuleMatchBy::Ip,
                ForwardingRuleDirection::Both,
                false,
            ),
            rule_shape(
                "mac-rule",
                &mac_addresses,
                ForwardingRuleMatchBy::Mac,
                ForwardingRuleDirection::From,
                true,
            ),
        ],
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].rule_id, "ip-rule");
    assert_eq!(rows[0].stale_addresses, ["192.0.2.10"]);
    assert_eq!(
        rows[0].reference_kind,
        ForwardingRuleAddressReferenceKind::IpMatch
    );
    assert_eq!(rows[0].direction, ForwardingRuleDirection::Both);
    assert!(!rows[0].enabled);
    assert!(rows[0].also_references_new_address);
    assert_eq!(rows[1].rule_id, "mac-rule");
    assert_eq!(
        rows[1].reference_kind,
        ForwardingRuleAddressReferenceKind::MacSnapshotOnly
    );
    assert!(!rows[1].also_references_new_address);
}

#[test]
fn forwarding_rule_address_diff_matches_ip_literals_by_numeric_value() {
    let addresses = ["2001:DB8:0:0:0:0:0:10"];
    let rows = forwarding_rules_referencing_old_device_address(
        "2001:db8::10",
        "2001:db8::20",
        [rule_shape(
            "ipv6-rule",
            &addresses,
            ForwardingRuleMatchBy::Ip,
            ForwardingRuleDirection::To,
            true,
        )],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].stale_addresses, ["2001:DB8:0:0:0:0:0:10"]);
}

#[test]
fn forwarding_rule_address_diff_is_empty_without_a_change_or_old_reference() {
    let old_only = ["192.0.2.10"];
    let new_only = ["192.0.2.20"];
    assert!(
        forwarding_rules_referencing_old_device_address(
            "192.0.2.10",
            "192.0.2.10",
            [rule_shape(
                "unchanged",
                &old_only,
                ForwardingRuleMatchBy::Ip,
                ForwardingRuleDirection::Both,
                true,
            )],
        )
        .is_empty()
    );
    assert!(
        forwarding_rules_referencing_old_device_address(
            "192.0.2.10",
            "192.0.2.20",
            [rule_shape(
                "new-only",
                &new_only,
                ForwardingRuleMatchBy::Ip,
                ForwardingRuleDirection::Both,
                true,
            )],
        )
        .is_empty()
    );
    assert!(forwarding_rules_referencing_old_device_address("", "192.0.2.20", []).is_empty());
}

#[test]
fn unseen_devices_use_the_exact_inclusive_duration_boundary() {
    let rows = devices_unseen_for_at_least(
        [
            last_seen("alpha", Some(1_000)),
            last_seen("beta", Some(2_000)),
            last_seen("gamma", Some(2_001)),
            last_seen("missing", None),
        ],
        12_000,
        10_000,
    );
    assert_eq!(
        rows.iter()
            .map(|row| (row.device_key, row.unseen_for_ms))
            .collect::<Vec<_>>(),
        vec![("alpha", 11_000), ("beta", 10_000)]
    );
}

#[test]
fn unseen_devices_use_the_latest_duplicate_and_clamp_future_timestamps() {
    let rows = devices_unseen_for_at_least(
        [
            last_seen("alpha", Some(1_000)),
            last_seen("alpha", Some(11_000)),
            last_seen("future", Some(20_000)),
        ],
        12_000,
        1,
    );
    assert_eq!(
        rows.iter()
            .map(|row| (row.device_key, row.last_seen_ms, row.unseen_for_ms))
            .collect::<Vec<_>>(),
        vec![("alpha", 11_000, 1_000)]
    );
}

#[test]
fn unseen_devices_handle_empty_inputs() {
    assert!(devices_unseen_for_at_least([], 12_000, 0).is_empty());
    assert!(devices_unseen_for_at_least([last_seen("  ", Some(0))], 12_000, 0).is_empty());
}
